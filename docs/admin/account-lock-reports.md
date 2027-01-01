# Account-lock reports

When an account's email address changes, AXIAM mails the **previous** address a
notice with a "this wasn't me" link (see the
[user guide](../user/email-change-notice.md)). It does so for a self-service
change, for a change an administrator makes through `PUT /api/v1/users/{id}`,
for a change a connected system makes through [SCIM](../api/scim-provisioning.md),
and for a change the [directory sync](../deployment/README.md#sync-what-the-job-disables-and-what-it-never-does) makes,
provided the previous address had been verified: an address that never proved
control is not given the power to take the account back. If a SCIM `PATCH` also
set a password, the notice says so.

A notice that cannot be queued within five seconds is given up and logged. The
change of address stands either way. The same limit holds for the mail that
verifies the new address. The notices of a directory run are sent
beside it, a few at a time; those still waiting when the server stops are lost.

An administrator's change through `PUT /api/v1/users/{id}`, and a change through
SCIM or by the directory sync, also clears the
address's verification and mails the new address the first-verification link,
exactly as a self-service change does: until that link is followed the new
address receives no password reset, and a later change away from it sends no
notice to it.

A connected system is not locked out by the link for good: it is refused only
while the report is open, and writes its address again at its next run after the
unlock. See
[upstream-managed accounts](#what-the-lock-does-not-undo-residuals).

Signing in through an external provider (OpenID Connect, OAuth2, SAML) never
changes the address of an existing account.

## What following the link does

The link is single-use, valid for 7 days and bound to that one change (user,
previous address, new address, change id). Only a hash of its secret is stored,
and the secret travels in the link's fragment (`#token=…`), which browsers never
send to a server, so it does not reach access or proxy logs. Confirming it on
the landing page does the following.

In **one transaction** with spending the link:

1. every other unused notice of the account is voided, so a chain of changes
   A → B → C cannot be walked back by a later link once A has reported;
2. the account is locked (`status: Locked`), and once that has committed the
   account is pushed to the tenant's
   [outbound SCIM targets](../api/README.md#outbound-scim-targets), which deactivate it;
3. the previous address is put back, marked verified. If that address now
   belongs to **another account** of the tenant it is **not** restored: the
   account keeps its current address, that address is marked **unverified**,
   and its pending password-reset and verification links are deleted. The
   report records both facts (`previous_address_restored`, `current_email`);
4. every pending password-reset and verification link of the account is
   deleted;
5. an **open** account-lock report is filed, marked `lock_incomplete` until the
   steps below finish.

Then, through the same code paths the rest of AXIAM uses:

6. the password is replaced by an unusable one (which also drops an OPAQUE
   record and moves the credential epoch, so every artefact of the old password
   is refused), and the account's address, if it is verified, gets the
   [password-changed mail](federation-account-linking.md#the-password-changed-mail);
7. **every TOTP secret and every WebAuthn credential** (passkeys and security
   keys) is removed, as `POST /api/v1/users/{id}/reset-mfa` does, so a factor
   enrolled with a stolen session does not survive. If your organization
   enforces MFA, the owner enrols a factor again at their next sign-in;
8. every session, session refresh token and OAuth2 refresh token is revoked
   (access tokens die with their sessions) and cached authorization decisions
   are dropped;
9. the SSF `account-disabled` event is emitted to subscribed receivers. They get
   `account-enabled` when the account is `Active` again: at the unlock, or, if an
   erasure was pending, when that is cancelled. An account that was already
   `Locked` before the report stays `Locked` at the unlock; they get the event
   once, when it is activated later (`PUT /api/v1/users/{id}` with
   `status: Active`, `POST /api/v1/users/{id}/unlock`, or a SCIM write that
   leaves it active).

When all of 6 to 8 succeed the report's `lock_incomplete` is cleared. If any of
them fails, the report keeps `lock_incomplete: true`, the failure is logged and
audited (`account.lock_incomplete`), and the unlock completes the wipe before it
does anything else. The account is locked either way.

While an account has an open report, no further notice of it can be redeemed
(the endpoint answers the same), and a notice of a deleted (tombstoned) tenant
is never redeemed.

Notices that expired or were used more than 30 days ago are deleted by the
background cleanup task (job `email_change_notice` in the sweep health
report). The 30 days cover late mail retries and a month of incident review;
the account-lock report, not the notice, is the lasting record.

The endpoint (`POST /api/v1/auth/email-change/report`) is unauthenticated and
rate-limited like sign-in, and always answers `200 {"received": true}`, so it
reveals nothing about the account or the link.

## Reviewing a report

**Identity → Account-lock reports** in the admin console, or
`GET /api/v1/account-lock-reports` (`?status=open|resolved`). Access takes the
permission **`users:review_lock_reports`**, which the seeded `admin` and
`super-admin` roles of every tenant hold. Grant it to a custom role to delegate
the review. Reports are per tenant; nobody sees another tenant's reports.

A report shows the previous address, the reported (new) address, whether the
previous address was restored and the account's address after the lock, the
status the account had before the lock (`previous_status`), whether
the lock completed, when the change happened and when it was reported.

It also shows the account's **address changes of the seven days before the
report** (`address_history`), oldest first, each with its time, the address
before and the address after. It is for reading only: the unlock takes no
address from it. Know what it leaves out:

- only a change away from a **verified** address is recorded (the notice is sent
  to nobody else), so every `old_email` in the list was verified, and a change
  away from an unverified address is missing. A step of a chain can therefore be
  absent: after A → B → C with B never verified, the list shows A → B only;
- at most 50 changes are kept, the oldest ones;
- a report filed before this was recorded has an empty list.

The list is copied onto the report when it is filed and lasts as long as the
report does: it is deleted with the account's erasure or the tenant.

Whether the request is genuine is your call: AXIAM records what happened, not who
is telling the truth. **Verify the person out of band**, through a channel you
already trust and that neither party to the dispute controls: their manager, a
phone number on record, an in-person check, your helpdesk's identity procedure.
**Never verify through the disputed mailboxes**, neither the previous address
nor the new one, and never by replying to a mail: either may be in the hands of
whoever changed the address (an expired domain, a former employer's mailbox, a
compromised account).

Before you decide, also look at:

- **Earlier changes of the same account.** The report is about one change. After
  A → B → C the holder of B can report the second one, which ends the link that A
  was sent. Read the report's list of address changes (above); if there is an
  older change, ask whether the person still
  reads the *first* address, and do not take B for the owner's because the
  report came from there.
- **The providers linked to the account** (*Users → the user → Federated
  Identities*), with the date of each link. The lock removes none. Remove one that
  was added about the time of the change and that the person does not recognise.
- **A pending erasure of the account.** Whoever took it over may have asked for
  its deletion. The report does not say so: look in the audit trail for a
  `gdpr.erasure_requested` row whose resource is the account, with no later
  `gdpr.user_pseudonymized`; its `scheduled_purge_at` is the date.
  A cancelled erasure leaves the same row, so ask the person about it.
  **Resolving the report does not stop the erasure.** Only the link in the mail
  that was sent when the erasure was requested cancels it, so have the person
  follow it first if they have it. It went to the address the account had at
  that moment, which may be the one in dispute; an administrator has no way to
  cancel. If the link is out of reach, let the person export what they need
  before that date.

## Unlocking

**Unlock and reset password** in the report's dialog, or
`POST /api/v1/account-lock-reports/{id}/unlock` with a required `outcome` and
an optional `resolution_note` (the console requires one). It requires a console
sign-in, and you cannot resolve a report about your own account.

The report is resolved in the same database transaction that changes the
account, and only while it is still open. If two reviewers act at once, one
decision applies as a whole; the other gets `409` and changes neither the
account nor the mail that is sent.

You choose where the password-reset mail goes:

| `outcome` | Meaning | Account address after the unlock |
|---|---|---|
| `restore_previous` | the report is genuine | the previous address (`old_email`), verified |
| `reject_report` | the change was genuine | the reported address (`new_email`), verified |

`restore_previous` answers `409` while the previous address belongs to another
account of the tenant (the lock could not restore it, or it was taken since):
use `reject_report`, or resolve the conflict by hand first (for example by
changing the other account's address) and unlock again. The reset mail never goes
to any address other than these two. The unlock:

- completes the lock's credential wipe (TOTP, WebAuthn credentials) if the
  report says `lock_incomplete`, and ends any session the account still has;
- puts the account on the chosen address, marked verified;
- replaces the account's password with an unusable one. An account that never had
  a password of its own, because a provider sign-in created it, still has none
  afterwards: if a provider [manages it](federation-account-linking.md#accounts-managed-by-the-companys-provider)
  no reset mail is sent and the person signs in there, and wrong passwords do not
  lock it;
- returns the account to the status it had before the report, and clears its
  failed-login counters. An account that was `Active`, or waited for the
  verification of its address, is `Active` again (a directory
  account whose entry is disabled or gone becomes `Inactive`: reactivate it once
  its directory has it again). One that an administrator had deactivated stays
  `Inactive`, and one that was already locked stays `Locked`: no reset mail is
  sent, and you activate or unlock it on the user's page if you want it back. A
  report from a release that did not record the status makes the account
  `Active`. An account with a pending erasure stays `Inactive`, and no reset mail
  is sent: the status is kept with the erasure request and comes back when it is
  cancelled. After that the person uses *Forgot password*. You can activate the
  account on the user's page before that; the erasure still happens on its date;
- marks the report **resolved**, recording you, your note and the outcome, in
  the same transaction as the account change: an unlock that fails before that
  leaves the account locked and the report open, and you can simply retry;
- mails a password-reset link to the chosen address, and the notice that the
  password was changed.

A report can be resolved once; a second unlock answers `409`.

While a report is open the account is unlocked **only** this way: the older
`POST /api/v1/users/{id}/unlock` and a `PUT /api/v1/users/{id}` that sets
`status: Active` or `PendingVerification` answer `409` with `conflict`. SCIM
cannot reactivate it either, and neither SCIM nor directory sync changes the
username or email address of a locked account. The user's own password reset
does not help either: its link is refused on an account whose status is
`Locked` or `Inactive`. The same holds for the link the unlock mails when the
account is `Inactive` for another reason, which the unlock leaves as it is:
reactivate the account first.

## Before you move to a new mail domain

Changing everybody's address, through SCIM, the directory or the API, sends every
person whose old address was verified a notice with a link that is valid for
seven days. Whoever receives mail at the old domain can use it, and so lock every
moved account, the reviewers' own included.

- Keep the old domain registered, and its mailboxes under your control, for at
  least seven days after the last change.
- Keep one administrator who holds `users:review_lock_reports` on an address that
  does not move, so that somebody can still unlock accounts. Nobody resolves a
  report about their own account.
- Tell people beforehand that the mail is genuine and that they need not follow
  its link.

## What the lock does not undo (residuals)

- **A chain of changes.** After A → B → C the holder of B can report first. That
  puts the account on B and ends the link A was sent, and the unlock offers only B
  and C. The report lists the earlier changes; see
  [Reviewing a report](#reviewing-a-report). To give the account back to A, unlock
  it and change its address to A at once. A is sent the link that verifies it,
  and after that *Forgot password* works there.
- **Linked providers.** The lock ends the sessions but removes no link to a
  sign-in provider. While the report is open the account does not sign in
  through one either; after the unlock it does. Check the links before you
  unlock.

- **What the account did while it was taken over.** If the account belonged to
  an administrator, anything created or changed with it in the meantime (users,
  role grants, OAuth2 clients and their secrets, service accounts and their
  keys, webhooks, SCIM or directory settings, API keys) stays. Review the audit
  trail for the account (`GET /api/v1/audit-logs?actor_id=…`) between the
  change and the report, and revoke what you do not recognise.
- **Directory accounts.** An account linked to an LDAP or Active Directory
  identity source has no local password to scramble: its password is the
  directory's and keeps working after the unlock. Reset it in the directory as
  part of the review. The lock itself holds: while the report is open, the
  directory's password does not sign in to AXIAM and the sync leaves the
  account's username and address alone. The MFA wipe and the session revocation
  apply as usual. After the unlock, the next full run writes the address the
  directory has, as described under *Upstream-managed accounts*: correct the
  directory first.
- **Certificates.** X.509 certificates issued to the account, and keys of
  service accounts it controlled, are not revoked by the lock. Revoke them under
  **PKI** if the takeover may have reached them.
- **Upstream-managed accounts.** After the unlock, a connected system that
  still holds the other address writes it again at its next run. That is a new
  change: the address it replaces gets a new notice, and the new one must be
  verified again. If the report is genuine, correct the address in the connected
  system **before** you unlock. If the change was genuine, unlock with
  `reject_report`: the account is then on that address already, and the next run
  changes nothing.

  While the report is open, nothing in SCIM reactivates the account:
  `PUT /scim/v2/Users/{id}` with `active: true` and a
  `PATCH` that sets `active` true (path form, add or replace, or the path-less
  value object) answer `409` in the SCIM error format, with no `scimType`
  (RFC 7644 defines only `uniqueness` for 409), and apply nothing, so the rest
  of the same request is dropped too. The refusal does not depend on the
  status the request read: the user repository refuses any write of `Active`
  while a report is open inside the write's own transaction, so a report filed
  between a caller's check and its write still holds; only the report's own
  unlock passes. The same holds for an account an administrator locked, with no
  report, and for a `password` written to either: SCIM never unlocks.
  `active: false` still ends the sessions of a locked account and leaves it
  `Locked`; writes that touch none of this still work. SCIM has
  no bulk endpoint (`/Bulk` is `501`). Directory sync does not write the
  username or address of such an account either (audited as
  `directory.sync_attribute_skipped`).
- **Other replicas' caches.** With the record cache enabled, a replica other
  than the one that served the report may serve the account's previous record
  from that cache for at most its lifetime. Sign-in reads the account from the
  datastore, and every session is revoked, so this affects reads only.

## Audit trail

| Action | When |
|---|---|
| `account.email_change_notice_sent` | the notice was queued for the previous address. The actor is the account that made the change; for SCIM the row also has `source: "scim"` and, for a provisioning token, its `scim_token_id`. For the directory sync the actor is the system, with `source: "directory_sync"` |
| `account.email_change_reported` | a valid link was used |
| `account.locked` | the account was locked by the report |
| `account.lock_incomplete` | a step of the lock (password, factors, sessions) failed; the unlock completes it |
| `account.lock_report_resolved` | a reviewer resolved the report |
| `account.unlocked` | the reviewer's unlock completed |

The audit rows carry identifiers only, never the addresses themselves.
