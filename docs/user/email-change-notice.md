# "Your email address was changed" notices

Whenever the email address of your account changes, whether you changed it, an
administrator did, or someone else did with your session, AXIAM sends a notice
to the **previous** address. The new address receives its usual verification
mail; the notice is only for the address the account is leaving.

The notice names the new address and the time of the change, and carries a
**"this wasn't me"** link, valid for **7 days**.

## If you made the change

Nothing to do. Ignore the notice.

## If you did not

Open the link. The page asks you to confirm; opening it alone does nothing, so
a mail scanner that fetches links cannot trigger it. When you confirm:

- the account is **locked**: nobody can sign in, you included;
- every session, refresh token and signed-in device is **signed out**;
- the account's address is put **back to this one**, the address that just
  received the notice;
- a **report** is filed for your administrators.

An administrator then checks the report, contacts you at this address, and,
once satisfied that the request is genuine, unlocks the account. The unlock
sends a **password-reset mail** to this address; choose a new password from it
to get back in. The old password no longer works: whoever changed the address
may know it.

You cannot unlock the account yourself, and a password reset from the sign-in
page does not unlock it either. That is deliberate: the person who changed your
address may control your mailbox later, and only a human check stops them.

The link works once. A second use, a use after 7 days, or a damaged link shows
the same "report received" page and changes nothing.

Administrators: see [Account-lock reports](../admin/account-lock-reports.md).
