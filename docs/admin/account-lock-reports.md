# Account-lock reports

When an account's email address changes, AXIAM mails the **previous** address a
notice with a "this wasn't me" link (see the
[user guide](../user/email-change-notice.md)). It does so for a self-service
change and for a change an administrator makes through `PUT /api/v1/users/{id}`,
provided the previous address had been verified: an address that never proved
control is not given the power to take the account back.

Changes written by an upstream identity source (SCIM provisioning, directory
sync, federation just-in-time updates) send no notice. The upstream source is
authoritative for those accounts, and a revert would be overwritten at the next
sync; protect them there.

## What following the link does

The link is single-use, valid for 7 days and bound to that one change (user,
previous address, new address, change id). Only a hash of its secret is stored.
Confirming it on the landing page:

1. locks the account (`status: Locked`);
2. puts the previous address back, marked verified;
3. revokes every session and OAuth2 refresh token of the account (access tokens
   die with their sessions) and drops its cached authorization decisions;
4. emits the SSF `account-disabled` event to subscribed receivers;
5. files an **open** account-lock report.

The endpoint (`POST /api/v1/auth/email-change/report`) is unauthenticated and
rate-limited like sign-in, and always answers `200 {"received": true}`, so it
reveals nothing about the account or the link.

## Reviewing a report

**Identity → Account-lock reports** in the admin console, or
`GET /api/v1/account-lock-reports` (`?status=open|resolved`). Access takes the
permission **`users:review_lock_reports`**, which the seeded `admin` and
`super-admin` roles of every tenant hold. Grant it to a custom role to delegate
the review. Reports are per tenant; nobody sees another tenant's reports.

A report shows the restored (previous) address, the reported (new) address, when
the change happened and when it was reported. Whether the request is genuine is
your call: AXIAM records what happened, not who is telling the truth. Contact the
owner through a channel you trust before unlocking.

## Unlocking

**Unlock and reset password** in the report's dialog, or
`POST /api/v1/account-lock-reports/{id}/unlock` with an optional
`resolution_note` (the console requires one). It requires a console sign-in, and
you cannot resolve a report about your own account. The unlock:

- marks the report **resolved**, recording you and your note;
- replaces the account's password with an unusable one;
- sets the account `Active` and clears its failed-login counters;
- ends any session the account still has;
- mails a password-reset link to the restored address.

A report can be resolved once; a second unlock answers `409`.

The account is unlocked **only** this way (or by the older
`POST /api/v1/users/{id}/unlock`, under `users:admin`, which does not resolve the
report or reset the password; prefer the report's unlock). The user's own
password reset does not unlock a locked account.

## Audit trail

| Action | When |
|---|---|
| `account.email_change_notice_sent` | the notice was queued for the previous address |
| `account.email_change_reported` | a valid link was used |
| `account.locked` | the account was locked by the report |
| `account.lock_report_resolved` | a reviewer resolved the report |
| `account.unlocked` | the reviewer's unlock completed |

The audit rows carry identifiers only, never the addresses themselves.
