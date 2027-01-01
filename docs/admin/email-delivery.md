# Email Delivery

**Last verified:** 2026-08-23

How AXIAM resolves an email configuration, how to test one before you rely on
it, and what each supported provider requires of the sender address. See also:
[Admin Guide](README.md), [Deployment Guide](../deployment/README.md).

---

## How a configuration is resolved

Every outbound message resolves its configuration from two rows:

1. The **organization baseline** — `PUT /api/v1/organizations/{org_id}/email-config`.
   Complete: delivery switch, sender identity, provider, credential.
2. The **tenant override** — `PUT /api/v1/tenants/{tenant_id}/email-config`.
   Partial. Every field is optional, and an omitted field inherits the
   baseline.

The effective configuration is the baseline with the tenant's overrides
applied. A tenant with no override row at all uses the baseline unchanged.

There is no per-message configuration and no server-wide fallback. **If the
organization has no email configuration, nothing sends** — a tenant override
alone is not enough, because an override is a diff against a baseline that has
to exist.

### Which fields are tri-state

`enabled` and `reply_to` distinguish three states, not two:

| Field       | Absent from the request | Present                       |
| ----------- | ----------------------- | ----------------------------- |
| `enabled`   | inherit the org switch  | `true`/`false` overrides it   |
| `reply_to`  | inherit the org address | `null` clears it; a string replaces it |

In the admin UI the "Override delivery on/off" and "Override sender identity"
checkboxes are what send or omit these fields. Leaving reply-to empty *while
the sender override is on* clears the organization's reply-to for that tenant;
to inherit it again, turn the sender override off.

### Secrets are write-only and preserve on omit

Provider credentials (`SmtpConfig.password`, `ApiProviderConfig.api_key`) are
encrypted at rest with `AXIAM__AUTH__EMAIL_ENCRYPTION_KEY` and are **never** returned
by any `GET`. On the write path an empty credential means *"no new secret
supplied — keep the stored one"*, which is why the admin panel can show a
provider's settings without ever holding its key.

Three consequences worth knowing:

- Changing an unrelated field (a sender name, the from address) does not
  require re-typing the credential.
- **Changing where the credential goes does** (#525). A stored SMTP password
  is kept only while `host`, `port` and `starttls` stay as they are, and a
  stored API key only while `api_url` stays as it is (or is removed, which
  sends to the provider's own endpoint). A save that changes the destination
  with a blank credential field is refused with `400 validation_error`
  (*"the SMTP host, port or TLS mode changed: enter the password again"*,
  or *"api_url changed: enter the API key again"*) and stores nothing —
  otherwise anyone allowed to edit the configuration, but never given the
  password, could point it at a server they run and receive the password in
  the next `AUTH`. Enter the credential in the same save. A relay configured
  with an empty password is not affected.
- **Switching provider kind does too.** A secret entered for SendGrid is not a
  Resend credential, so a kind change with a blank credential field does not
  carry the old one across — the new configuration has no credential and is
  refused with *"email configuration is incomplete"* until you supply one.

---

## Test it before you rely on it

`PUT` validates structure, and checks where the provider is (see
[Where a provider may be](#where-a-provider-may-be)) — it resolves the host but
never opens a connection to the provider, by design: a write path that made a
live network call would fail for reasons unrelated to the configuration being
written. Real sends then happen on an AMQP
consumer in a different process, so a provider's rejection lands in that
consumer's log, not in front of the operator who configured it.

Use the delivery self-test instead:

```
POST /api/v1/organizations/{org_id}/email-config/test
POST /api/v1/tenants/{tenant_id}/email-config/test
```

or the **Send test email** button under either email panel in the admin UI.

It resolves the effective configuration, builds the provider and sends one real
message, then reports what happened. A success names the provider and the
message id. A failure is deliberately terse: a provider host the deployment's
address policy refuses is a `400` (for a host *name*, one sentence whatever the
name resolved to), and a provider that could not be reached, or that rejected
the message, is a generic `500` — the provider's own words, and the cause of a
failed connection, are in the server's log (`target: axiam::email`), where the
operator can read them. The tenant-scoped variant tests the *merged*
configuration, so it is the one that answers "does this tenant actually
deliver".

The endpoint takes **no recipient**. The server reads the caller's own address
from their user record, so the test can only mail the person invoking it. It is
gated on `email_config:write`, and each of the two routes is rate-limited per
address (`AXIAM__RATE_LIMIT__EMAIL_TEST_PER_MIN`, ten a minute by default): a
`429` means wait a minute.

---

## Mail templates

The subject, HTML body and text body of each mail can be replaced, by an organization and by a tenant
(#1110). The **Mail Templates** panel sits below the mail configuration in the admin UI.

```
GET           /api/v1/organizations/{org_id}/email-templates
GET PUT DELETE /api/v1/organizations/{org_id}/email-templates/{kind}
GET           /api/v1/tenants/{tenant_id}/email-templates
GET PUT DELETE /api/v1/tenants/{tenant_id}/email-templates/{kind}
```

**Inheritance.** A mail uses the tenant's template, else the organization's, else the built-in one. A read
returns the effective texts and their `source` (`tenant`, `organization` or `builtin`). A `PUT` replaces all
three texts; `DELETE` returns to the inherited ones.

**Who may change them.** As for the mail configuration: `email_config:read` and `email_config:write`, an
organization-level principal with an unrestricted reach for the organization's routes, the caller's own
tenant for the tenant's. There is no separate permission, because whoever sets the mail server already sees
every mail sent through it. An organization's template also applies to tenants that have their own mail
server and no template of their own.

### Kinds and placeholders

Every mail is given `{{username}}`, `{{email}}`, `{{tenant_name}}` and `{{org_name}}`. A value that cannot be
read is rendered as `unknown`. For an administrator notification, `username` and `email` are the actor's.

| Kind | Further placeholders | Link required |
| --- | --- | --- |
| `activation` | `action_url`, `expiry_time` | yes |
| `password_reset` | `action_url`, `expiry_time` | yes |
| `mfa_setup_reminder` (nothing sends this mail today) | `action_url` | yes |
| `admin_notification` | `event`, `action`, `outcome`, `details`, `suppressed_count`, `window_note` | no |
| `deletion_scheduled` | `action_url`, `expiry_time` | yes |
| `export_ready` | `action_url`, `expiry_time` | yes |
| `ciba_approval` | `client_name`, `binding_message`, `action_url`, `expiry_time` | yes |
| `email_change_notice` | `new_email`, `changed_at`, `password_note`, `change_id`, `action_url`, `expiry_time` | yes |
| `federation_linked` | `provider_name`, `linked_at`, `external_account` | no |
| `federation_link_invitation` | `provider_name`, `action_url`, `expiry_time` | yes |
| `federation_unlinked` | `provider_name`, `unlinked_at` | no |
| `password_changed` | `changed_at`, `changed_by`, `linked_providers` | no |
| `sign_in_factor_changed` | `change`, `changed_at`, `changed_by` | no |

Values are HTML-escaped in the HTML body. The raw `token` is not a placeholder: use `action_url`.

### What is refused at the save (`400`)

The message names each field and rule and never repeats the text.

- A placeholder the mail is not given, or a `{{` that is never closed.
- An empty subject or body, a subject over 255 bytes or with control characters, `{{action_url}}` in the
  subject, a body over 64 KiB.
- For a kind with a link: a text body without `{{action_url}}`, or an HTML body without
  `<a href="{{action_url}}">`.

The link carries a single-use secret, so nothing in the mail may send it elsewhere when the mail is merely
opened. For a kind with a link:

- `{{action_url}}` may be the whole `href` of an `<a>`, or text standing on its own: white space, a tag or the
  end of the text on both sides, so no full stop directly after it. A comment or an inline tag (`span`, `b`,
  `a`, …) does not count: the text is judged as it reads without them, so put white space or a block element
  (`p`, `div`, `br`, `td`, …) around it. The text body follows the same rule and
  also accepts `<{{action_url}}>`. It may not be inside another attribute, a longer address, a comment,
  `<style>` or `<title>`.
- The HTML must be simple enough to check without a full parser: attribute values quoted, comments and tags
  closed, a `<` in text written `&lt;`.
- `script`, `svg`, `math`, `iframe`, `frame`, `object`, `embed`, `template`, `link`, `base` and a few other
  elements, the `ping` attribute and a repeated attribute are refused. So are forms and what belongs to them:
  `form`, `input`, `button`, `select`, `option`, `optgroup`, `datalist`, `textarea`, `keygen`, `isindex`.
  `<meta http-equiv>` is accepted for `Content-Type` only, so not for `refresh`.
- Event handler attributes (every attribute whose name starts with `on`) are refused.
- A link you write may be an `https`, `http` or `mailto` address, or one without a scheme (`#top`, `/help`).
  Everything up to its `:` must be written out: no placeholder and no character reference there
  (`mailto:{{email}}` is accepted, `href="{{email}}"` is not).
- A `<style>` block or a `style` attribute may not load anything, because what it loads can depend on what the
  mail shows: `url()`, `image-set()`, `src`, `@font-face` and `@import` are refused, and so are placeholders and
  backslashes. A block may not use attribute selectors. In an attribute only quotes and `&` may be written as
  character references (`&quot;`, `&#39;`, `&amp;`). For a picture use `<img src="https://…">`.
- An ordinary comment is ignored. A conditional comment is read as markup by Outlook, so its content must keep
  the same rules and close every tag it opens with `>`: `<!--[if mso]>…<![endif]-->` and
  `<!--[if !mso]><!-->…<!--<![endif]-->` are accepted, other forms are refused.

What is **not** checked: the wording, other links you add, and images that load from your own servers. Such an
image can tell that server who opened the mail. The check proves that the link is in the mail, not that the
reader can see it: CSS can hide it. A template written straight into the database is used as it
is. So is one saved before a rule was added: the check runs at the save, never at sending, and such a
template is refused only when it is next saved.

---

## Delivery and time limits

One SMTP exchange, from resolving the host to the server's last reply, may take
60 seconds; an HTTP provider's request, 10. A send that is cut counts as a failed
attempt. A mail is attempted three times, with waits of 10 and 20 seconds. If the
server had already taken a message whose exchange was cut, the retry delivers it
a second time.

Up to eight mails are sent at a time, and at most one per tenant, so a slow
server delays its own tenant's mail only. The mail consumer holds at most 32
mails of one tenant, each for at most a minute before its turn; the rest wait on
`axiam.mail.outbound.deferred` and come back after 5 seconds. A mail that is
still waiting there a day after it was queued is given up, with
`email.delivery_failed` and `error_class` `backlog_expired`. Without a broker
(minimal profile) at most 256 mails of one tenant wait; one beyond that is given
up with `tenant_queue_full`.

At a stop the server takes no further mail and waits briefly for the sends under
way. A mail it did not finish is delivered again by the broker.

## Where a provider may be

The provider's address is chosen by an organization or tenant administrator,
so AXIAM holds it to a rule the deployment's operator sets (#529). It is
checked when you save a configuration and again at every send.

- **SMTP host.** The host is resolved once and every address it resolves to
  must be allowed: loopback (`localhost`, `127.0.0.1`), the cloud metadata
  service (`169.254.169.254`) and the rest of link-local, unspecified,
  multicast and reserved addresses, and AXIAM's own ports on its own host, are
  always refused. A **private** address (`10.x`, `172.16–31.x`, `192.168.x`,
  `100.64.x`, `fc00::/7`) is allowed only if the operator listed its network in
  `AXIAM__EMAIL__ALLOWED_PRIVATE_NETWORKS`. The connection then goes to the
  address that was checked, and the relay's certificate is still verified
  against the host name you configured.
- **API URL** (SendGrid, Postmark, Resend, Brevo, when you set `api_url`). It
  must be `https`, its host must resolve to public addresses only (or be one
  the operator named in `AXIAM__PKI__SSRF_ALLOWED_HOSTS`), and a redirect is
  never followed — the API key would go with it. Leaving `api_url` unset uses
  the provider's own endpoint, which is not checked.

A refused **name** is answered with one sentence — "the email provider host
does not resolve to an address this deployment permits an email connection
to" — whatever it resolved to, so the answer cannot be used to map the
deployment's network; an address you typed is answered with the rule it broke.
If a relay you rely on is refused, it is on a private network the operator has
not listed: ask them to add it. A configuration that is switched off
(`enabled: false`) is saved without the check, since it sends nothing.

---

## Sender domains, per provider

Almost every failed first configuration is a sender-domain problem rather than
a credential problem. A provider will accept your API key and still refuse the
message, because the `from_email` you configured is on a domain you have not
proven you control:

```
Resend returned 403 Forbidden: {"statusCode":403,"message":"The example.org
domain is not verified. Please, add and verify your domain on
https://resend.com/domains","name":"validation_error"}
```

`example.org` here is the *sender*, not the recipient. Pointing the sender at a
domain you own but have not verified fails the same way, and so does an invented
one.

### Resend

Resend's free tier gives you a sending domain with no DNS setup at all:
`onboarding@resend.dev` is pre-verified on every account. Configure the
organization baseline as:

- **From address:** `onboarding@resend.dev`
- **From name:** anything
- **Provider:** Resend, with an API key from
  <https://resend.com/api-keys>

With an unverified-domain sender the free tier can only deliver to the address
that owns the Resend account; that is enough for the self-test, which sends to
the caller. To reach other addresses, add a real domain at
<https://resend.com/domains> and publish the SPF/DKIM records it prints.

Resend also runs fixed simulator addresses — `delivered@resend.dev`,
`bounced@resend.dev`, `complained@resend.dev` — which accept mail without
delivering anything, for exercising the bounce path.

**Do not invent a sender domain.** `admin@axiam.org` and friends look plausible
and are simply someone else's domain, or nobody's; either way they never
verify.

### SendGrid

Requires Single Sender Verification (one address, confirmed by clicking a link
in mail sent to it) or full domain authentication. The free tier includes
both. An unverified sender is a `403` with `from address does not match a
verified Sender Identity`.

### Postmark

Requires a verified Sender Signature for the exact `from_email`, or a verified
domain. New accounts are sandboxed until approval and can only send to
addresses on the account's own domain.

### Brevo

Requires a validated sender address or an authenticated domain. Brevo's free
tier permits an individual sender address validated by email, with no DNS
changes.

### SMTP

No provider-side verification, but the relay's own rules still apply: most
require the envelope sender to be a mailbox the authenticated user may send as.
An empty password is accepted — a relay that accepts mail from AXIAM's network
without credentials is a legitimate deployment — but an empty **host** is
refused, and so is a relay on `localhost`: run it as its own service and have
the operator list its network (see [Where a provider may be](#where-a-provider-may-be)).
The connection is always TLS — implicit (port 465) or STARTTLS (port 587) — and
the relay's certificate must be valid for the host name you configured and chain
to a public root. A private CA is not accepted, and `SSL_CERT_FILE` does not
change that.

---

## Diagnosing a failure

| Symptom | Cause |
| --- | --- |
| `no email configuration applies to this tenant` | The organization has no baseline row. Set one; a tenant override alone does not send. |
| `email configuration is incomplete: the ... is empty` | The stored credential is empty. Re-save the configuration with the credential filled in. Usually follows a provider-kind switch with a blank credential field. |
| `email is disabled for this scope` | The effective `enabled` is false — either the org switch or a tenant override of it. |
| `... does not resolve to an address this deployment permits an email connection to` | The provider's host is refused by the deployment's address policy: a private address outside the operator's `AXIAM__EMAIL__ALLOWED_PRIVATE_NETWORKS`, loopback, the metadata service, or a name that does not resolve. See [Where a provider may be](#where-a-provider-may-be). |
| `the connection to the email provider failed` (server log), a `500` from the self-test | The address was allowed but nothing answered, or the TLS handshake failed: refused, reset and timed out read the same; the server log names the cause. |
| `403 ... domain is not verified` (or a provider's equivalent) | The **sender** domain is not verified with the provider. See the per-provider section above. |
| `401`/`403` naming the key or token | The credential is wrong or revoked. |
| Nothing at all, no error | Delivery is asynchronous. Check the mail consumer's log for `email.delivery_failed` audit events, and use the self-test to reproduce it in the foreground. |

A mail is attempted three times with exponential backoff and then dropped,
writing an `email.delivery_failed` audit entry. The mail itself is not kept: it
holds an address and often a link that still works. A mail that is not attempted
at all, because no usable email configuration applies or its user cannot be read,
is dropped too, and only the server log says so
(`Mail config/infra error`). The audit entry carries
the provider name and a coarse error class but **never** the recipient address
or any other PII, so the provider's full message lives only in the consumer's
log — which is exactly why the self-test exists.
