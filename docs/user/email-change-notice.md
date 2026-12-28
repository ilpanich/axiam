# "Your email address was changed" notices

Whenever the email address of your account changes, whether you changed it, an
administrator did, a connected system such as your company's personnel system or
directory did, or someone else did with your session, AXIAM sends a notice
to the **previous** address. The new address receives its usual verification
mail; the notice is only for the address the account is leaving.

The notice names the new address and the time of the change, says so if the
password was changed in the same step, and carries a
**"this wasn't me"** link, valid for **7 days**.

## If you made the change

Nothing to do. Ignore the notice.

## If you did not

Open the link. The page asks you to confirm; opening it alone does nothing, so
a mail scanner that fetches links cannot trigger it. When you confirm:

- the account is **locked**: nobody can sign in, you included;
- every session, refresh token and signed-in device is **signed out**;
- the password is **replaced**, and every authenticator app and passkey or
  security key on the account is **removed**, including any the other person
  may have added. If your organization requires a second factor, you set one up
  again at your next sign-in;
- the account's address is put **back to this one**, the address that just
  received the notice, unless another account has taken this address since;
- a **report** is filed for your administrators.

A mail that your password was changed follows, now and again when an
administrator unlocks the account. Both are part of this.

An administrator then reviews the report. They confirm who you are **through a
channel they already trust**, such as your manager, a phone number on record or
your organization's helpdesk, and not by writing to this address or the new one:
either mailbox may be the one in the wrong hands. Nobody will ask you for a
password or a code.

Once satisfied, the administrator unlocks the account and decides where the
**password-reset mail** goes: back to this address if the report is genuine, or
to the new address if the change turns out to have been genuine after all.
Choose a new password from that mail to get back in. The old password no longer
works: whoever changed the address may know it.

You cannot unlock the account yourself, and a password reset from the sign-in
page does not unlock it either. That is deliberate: the person who changed your
address may control your mailbox later, and only a human check stops them.

The link works once. A second use, a use after 7 days, a damaged link, a link
from an earlier change once a report is already open, or a link of a workspace
that has been deleted shows the same "report received" page and changes nothing.

Administrators: see [Account-lock reports](../admin/account-lock-reports.md).
