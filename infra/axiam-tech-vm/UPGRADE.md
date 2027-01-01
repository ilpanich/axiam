# Upgrading the running VM

This guide moves the running axiam.tech VM from one AXIAM release to the next. It was written for
the step from **1.7.1** to the release that follows it, and says so where something holds for that
step only. `<version>` stands for the release you upgrade to, for example `1.8.0`.

Everything runs from your PC, in `infra/axiam-tech-vm`. You need the three things you always need
there: SSH access to the VM, your `host/install.env`, and **three of the five Vault shares**.

**The short version**

```bash
./run.sh accounts                        # step 2: who may create organizations
./run.sh upgrade --dry-run <version>     # step 3: changes nothing
./run.sh upgrade <version>               # step 4: prepares, backs up, upgrades, checks
./run.sh rollback …                      # only if you must go back
```

From 1.9.0, `upgrade` can also switch to the new encryption format:
[The new encryption format](#the-new-encryption-format).

**What it means for your users.** AXIAM does not answer from the moment the backup starts until the
new release is up. In the rehearsal, with little data, that was under a minute. Announce a window
of 30 minutes, so that you have time to look and, if needed, to go back. Sign-ins, sessions, access
tokens, refresh tokens and passkeys stay valid: neither the issuer nor the signing key changes.

---

## Step 1: bring your PC to the new release

The scripts on your PC upgrade the VM, so they must be those of the new release. Your
`host/install.env` is not part of the repository and stays as it is.

```bash
git fetch --tags && git verify-tag v<version> && git checkout v<version>
```

- *What can go wrong:* `git checkout` refuses because you have local changes. Nothing has happened
  yet: commit or stash them first.
- *Way back:* `git checkout` of the branch you were on.

Read the upgrade notes,
["Upgrading from 1.7.1 to 1.8.0"](../../docs/deployment/README.md#upgrading-from-171-to-180). They are
for every deployment; this guide is the same procedure for this VM. Entries marked **act** need
something from you, those marked **check** may. [Below](#what-the-step-from-171-changes-on-this-vm) is what they mean for this VM.

## Step 2: decide three settings

They go into `host/install.env`. All three are optional for the server. The first one is asked for
when you come from 1.7, because it must be in place before the first start of the new release.

**`PASSWORD_HASH_1_7_COMPAT`: do you want to be able to go back without losing data?**
AXIAM stores a password as a hash, a value from which the password cannot be read back. The new
release writes a new form of it, and 1.7.1 cannot read that form. Whoever signs in with a password
on the new release would then be locked out after a return to 1.7.1.

```bash
PASSWORD_HASH_1_7_COMPAT="true"
```

With `true`, the old form is kept, and it is no weaker than it is today. This is the recommended
choice for the first days. [Step 6](#step-6-some-days-later-close-the-way-back) removes it. With
`false`, the only way back is the backup: in the rehearsal, everybody who had signed in on the new
release got an internal error on 1.7.1. This VM is concerned: its Vault holds a *pepper*, the
secret that the new form depends on.

**`DEPLOYMENT_OPERATORS`: who may create an organization?**
From the release after 1.7.1, this is no longer a right of every organization's `super-admin`. It
belongs to the account that set the deployment up. Your VM was set up before AXIAM recorded which
account that was, so **nobody** can create an organization until you name one. Everything else works.

```bash
./run.sh accounts
```

lists the accounts at organization level with their user IDs, and marks the one whose e-mail is
`BOOTSTRAP_ADMIN_EMAIL`. Check that it is the account you use, and copy its ID:

```bash
DEPLOYMENT_OPERATORS="01234567-89ab-cdef-0123-456789abcdef"
```

You can also leave this empty and set it later. `./run.sh install --from config` then applies it,
with a restart of AXIAM.

**`AMQP_AUTHZ_REPLY_QUEUES`: leave it out**, unless you run a program *on the VM itself* that asks
AXIAM for authorization decisions over the message broker and reads the answers from a queue with a
fixed name. The broker of this VM cannot be reached from outside.

- *What can go wrong:* a typing error in one of these values would stop the server at its start.
  The installer therefore checks them first and changes nothing if one is wrong.

## Step 3: look before you leap

```bash
./run.sh upgrade --dry-run <version>
```

It checks that the images are published and shows which release runs, the settings of step 2 and
the plan. It changes nothing.

Before you go on:

- Close the certification window if it is open: `./run.sh up --window off`.
- Have the three Vault shares at hand, and about 1 GB of free disk on the VM
  (`./run.sh ssh df -h /`).
- Finish what is under way: a change of the pepper, the move of a certificate authority's key, open
  reports about locked accounts.
- Do not change users, clients, webhooks or certificates during the upgrade.

## Step 4: upgrade

```bash
./run.sh upgrade <version>
```

It asks you to type `upgrade`, and then does three things.

**1. Prepare. AXIAM keeps running.** It verifies the signature of the release tag, checks the
cosign signature of each image against `release.yml` at that tag, downloads the images by the
verified digest and tests the renewal of the TLS certificate.

- *What can go wrong:* a network problem, or a tag that your key did not sign.
- *Way back:* none needed. The old release keeps running, and `install.env` names it again.

**2. Back up. AXIAM stops here.** You are asked for three Vault shares. Vault can only be copied
with an administrator's token, and this VM deliberately keeps none. The shares make a temporary
one, which is revoked before AXIAM stops. The script then stops AXIAM and copies the database, the
secrets and the settings. **It proves the copy:** it starts the database and the Vault of the copy
in throwaway containers without a network, opens Vault with your shares and compares the number of
rows in every table. At last it brings the archive to your PC and compares the checksums.

The archive lies in `~/axiam-infra/backups/axiam-tech/`. **It is a secret**: it holds the key that
signs your tokens, the database password and the data of all users.

- *What can go wrong:* a mistyped share, a full disk, or a copy that does not match. The upgrade
  then **stops**. It never goes on without a proven backup.
- *Way back:* the old release starts again by itself. If AXIAM does not answer, run `./run.sh up`.

**3. Start the new release.** It changes the structure of the database once, at its first start
(the *migrations*), and then answers. After that the script runs its checks. Among them: the issuer
address, both images, the TLS versions, and whether the database has reached the last migration of
the release.

- *What can go wrong:* see [When something goes wrong](#when-something-goes-wrong).
- *Way back:* from here on, one of the two ways in [Going back](#going-back).

`--without-vault` leaves Vault out of the backup, for the case that you cannot reach three shares.
Then the archive does not help if Vault's data is lost too, and you could not start AXIAM after the
next reboot either: sort that out first. `--without-backup` skips the backup altogether and asks
for a sentence as confirmation. Please do not use it on this VM.

## Step 5: the checks only you can do

1. **Sign in** at `https://id.axiam.tech` with your password and your second factor or passkey.
2. **Sign in to one application** that uses AXIAM, the way your users do. If you offer "Sign in
   with …" providers, try one of each kind.
3. **Read the audit log** in the console: your sign-in must be in it, with your own address.
4. **If your people sign in through your company's own provider, let it manage its accounts. Do
   this right after the upgrade, before people link other providers.** From this release on,
   somebody who signs in only through that provider can link a private one, such as GitHub, and
   remove the company's. If you later remove them at the company's provider, they can still sign in
   to AXIAM. The setting `manages_accounts` prevents it: the people linked to that provider can no
   longer add or remove providers themselves, and get no first password by mail. It is **off** after
   the upgrade, for every provider. You find it in the console, in the settings of the provider ("This provider manages its accounts"), or
   in the API: `PUT /api/v1/federation-configs/{id}` with `{"manages_accounts": true}`. Turn it on
   for the company's provider only, not for Google or GitHub as a convenience.
   It takes away no way in that somebody already has. **Still disable the AXIAM account of everybody
   who leaves.** More: [accounts managed by the company's
   provider](../../docs/admin/federation-account-linking.md#accounts-managed-by-the-companys-provider).
5. **Read the messages** that the checks printed at the end. These are normal on this VM:

   | Message | Meaning |
   |---|---|
   | `AXIAM__AUTH__PASSWORD_HASH_1_7_COMPAT=true: …` | You chose `true` in step 2. It goes with step 6 |
   | `No deployment operator, so nobody can create an organization` | `DEPLOYMENT_OPERATORS` is empty |
   | `Storage engine could NOT be attested` | SurrealDB cannot tell AXIAM how it stores data. This VM stores it on disk |
   | `gRPC STRICT REVOCATION enabled` | Part of the high-security profile |
   | `this credential was read from the environment` | The broker's address with its password comes from `docker/.secrets`, as before. Who can read it there or in the container already controls this VM |

   A message that is not in this list deserves a look at the upgrade notes.
6. From your PC: `./run.sh check-ports`.
7. **Certification.** The release changes OAuth2 and OpenID Connect code. The certified result
   belongs to the exact image that was tested, so run the plans again against the new one (runbook
   [§11](../../claude_dev/axiam-tech-vm-runbook.md#11-the-certification-runs-from-the-hosted-suite)),
   and record the new image digests (§11.5).

If one of the first three fails and you find no reason quickly, go back. The sooner, the less is lost.

## Step 6: some days later, close the way back

When you no longer expect to return to 1.7.1, set `PASSWORD_HASH_1_7_COMPAT="false"` (or delete the
line) and apply it:

```bash
./run.sh install --from config
```

AXIAM restarts, which takes less than a minute. From then on each password takes the new form when
its owner next enters it, and the only way back to 1.7.1 is the backup.

Delete the archives you no longer need, on your PC and on the VM (`~/axiam-tech-backups`; only the
two newest stay there by themselves). They hold personal data.

---

## Going back

There are two ways. **Try the first one first**, if you chose `true` in step 2.

| | Keep the data | Restore the backup |
|---|---|---|
| Command | `./run.sh rollback --keep-data 1.7.1` | `./run.sh rollback ~/axiam-infra/backups/axiam-tech/axiam-1.7.1-….tar` |
| What it does | Starts 1.7.1 on the present database | Puts the database of the backup in place, then starts 1.7.1 |
| When | The new release misbehaves, the data is sound | The data itself is wrong, or the first way did not help |
| What is lost | Nothing that 1.7.1 knows. What only the new release knows has no effect | **Everything written since the backup** |
| Condition | `PASSWORD_HASH_1_7_COMPAT="true"` since the first start of the new release. Otherwise everybody who has signed in with a password since then is locked out | None |

Both ways stop AXIAM for about as long as the upgrade did.

**What 1.7.1 does not know when you keep the data.** What you set up on the new release stays in the
database, but 1.7.1 does not act on it. `manages_accounts` protects nothing there, and the
`super-admin` of any organization can create organizations again. A replaced webhook secret counts at
once: 1.7.1 signs with the new one alone. All of it takes effect again when you upgrade again.

**Locked out after keeping the data?** Then the condition was not met. Nothing is lost: upgrade again
and the passwords work again, or restore the backup.

**What restoring the backup loses, in plain words.** New accounts, changed passwords, new second
factors and passkeys, new clients, consents, and the audit records of that time. Who
has signed in since the backup, or whose application has renewed its tokens since then, must sign
in again. Restoring also
**undoes what took something away**: an account you disabled, a role you removed or a session you
ended is back, and so is the data of a person you erased. Note such changes while the way back is
open, and repeat them.

Vault is not touched by either way, and need not be: the upgrade adds no secret to it. One
exception: if you **revoked a certificate authority** since the backup, its key is gone from Vault
while the restored database shows it as active. Revoke it again.

Before anything is replaced, the script tests the archive once more, asks you to type the name of
the issuer, and keeps the present database as `~/axiam-tech-backups/replaced-….tar.gz` on the VM.
The VM keeps the two newest of these copies and removes older ones; delete them when you are done,
they hold your data. If the restore stops half way, run the same command
again.

After going back, set your PC's checkout back too, once you have no more need of `rollback`: 1.7.1
does not have these scripts.

---

## The new encryption format

From 1.9.0, AXIAM can write the secrets it stores (second factors, passkeys, keys, webhook and
provider credentials) in a new form. It is **off** until you switch it on; a plain `upgrade` changes
nothing about it. **1.8 cannot read the new form.** What it means:
[Encryption at rest](../../docs/deployment/README.md#encryption-at-rest-the-new-format-and-its-keys).

```bash
./run.sh upgrade --encrypt-new-format <version>   # with an upgrade
./run.sh upgrade --encrypt-new-format             # later, on the release that runs
```

It does this and stops at the first failure:

1. Checks: release 1.9.0 or later, disk space, `AT_REST_FORMAT` valid, and on a 1.9 server
   `rekey --status` (every value opens).
2. The upgrade as in step 4, in the old form, with its backup (not with `--without-backup`) and checks.
3. `rekey --status` again, then `AT_REST_FORMAT=envelope` in `host/install.env`, restart, checks.
4. `rekey`, which rewrites the stored values beside the running server. If rows changed meanwhile, it
   runs again, three times at most.
5. `rekey --status`: no value in the old form may be left. `export_job` and `ciba_request` expire by
   themselves and do not count.

**After a failure or an interruption**, run the same command again. It takes another backup
(three shares) unless nothing is left to do. AXIAM reads both forms, so it keeps working in
between. If the script says AXIAM is not running, `./run.sh up` first.

**If it lists rows by table and ID**, only those rows are the cause, and the same command stops there
again until they are cleared:
[Rows that rekey cannot rewrite](../../docs/deployment/README.md#rows-that-rekey-cannot-rewrite).

**Afterwards**, keep the encryption keys in Vault: older backups open only with them. Later upgrades
stay on the new format.

**`envelope_only`** also refuses the old values, which is what stops somebody from moving a stored
value to another row. Wait 24 hours after the switch, set `AT_REST_FORMAT="envelope_only"` in
`host/install.env` and run `./run.sh install --from config`. It refuses while old values are left, and
needs AXIAM running for that check.

**After `rollback <archive>` or `rebuild <archive>` with a backup from before the switch**, the old
values are back. The scripts therefore start AXIAM with `envelope` instead of `envelope_only`. Run
`./run.sh upgrade --encrypt-new-format`, then set `envelope_only` again.

**The way back** to 1.8 starts on 1.9:

```bash
./run.sh upgrade --encrypt-old-format      # backup, compat_1_8, rekey --to-legacy, status
./run.sh rollback --keep-data <1.8 version>
```

It takes the same backup as an upgrade first (three shares; `--without-vault` is allowed,
`--without-backup` is not), because it rewrites every stored secret. With nothing left to rewrite
it takes none and changes nothing on the running server.

`rollback --keep-data` and `install` refuse a release before 1.9 until the first command has proven
that no value in the new form is left. If 1.9 is too broken for it, restore a backup
(`rollback <archive>`): the database of an archive made before the switch holds no new values.

Files of personal data exports made in the new form cannot be opened by 1.8. Wait 24 hours before the
rollback, until they have expired, or those users ask for their export again.

---

## When something goes wrong

Look at the server's own words first. They usually name the reason:

```bash
./run.sh ssh docker logs --tail 40 axiam-server
```

| What you see | What it means | What to do |
|---|---|---|
| "The preparation failed" or "No good backup, so no upgrade" | The database is unchanged | Read the lines above. AXIAM down? `./run.sh up`. Then try again |
| The VM or its disk is lost | Going back does not help | `./run.sh rebuild <archive>` on a new VM: runbook [§13.3](../../claude_dev/axiam-tech-vm-runbook.md#133-backups) |
| "axiam-server is not healthy after 3 minutes" | The first start takes longer, or failed | Read the log. If it still migrates, wait, then `./run.sh install --only verify` |
| `Another instance holds the migration lease; waiting for it` | An earlier start was cut off during a migration | Wait. It goes on by itself after five minutes at most |
| The log names an `AXIAM__…` setting and the server restarts again and again | It refuses a value | Correct `host/install.env`, then `./run.sh install --from config` |
| `Migration v… is not recorded but …` | The database is not in the state this release expects | Do not repair it by hand under time pressure: restore the backup |
| "Vault is SEALED", or AXIAM down after a reboot | Vault was restarted | `./run.sh up`, and three shares |
| Some checks failed, but AXIAM works | One check of the list is red | Read which one, then `./run.sh install --only verify` |

You may run `./run.sh upgrade <version>` again at any time. It takes another backup first. That one
may already hold the new database structure, so **keep the archive of the first upgrade**: its
`MANIFEST` says `schema=128`. Show it with `tar -xOf <archive> ./MANIFEST`.

---

## What the step from 1.7.1 changes on this VM

The full list is in the upgrade notes (step 1). From it, for this VM:

**No action needed**

- *Vault*: no new secret and no new policy. Nothing has to be seeded again.
- *Compose files*: one new temporary directory in memory for a list of public certificates.
  SurrealDB, RabbitMQ and Vault keep their versions and are not restarted by the upgrade itself.
  The backup restarts SurrealDB. They have a command of their own: [UPGRADE-STACK.md](UPGRADE-STACK.md).
- *Client certificates on port 8443*: the list in `client-ca.pem` is yours, and AXIAM does not
  write to it.
- Notes about several servers side by side ("replicas", "rolling upgrade"): this VM has one.

**Look at it if you use it**

| You use … | Then |
|---|---|
| a script that creates organizations | It must sign in as an operator (step 2) through `/api/v1/auth/login`. A token of an OAuth2 client no longer works for this |
| "Sign in with …" providers | People can now link and unlink providers themselves, and are offered a link when the address already has an account. For your company's own provider, see [step 5](#step-5-the-checks-only-you-can-do), point 4. If a plain OAuth2 provider such as GitHub is your only way in: its people can now also set an AXIAM password |
| webhooks | Deliveries carry a second signature. After you change a secret, both the old and the new one sign for 24 hours. The AXIAM SDKs of 1.7.1 accept this. A receiver of your own that compares the whole `X-Axiam-Signature` header must split it at the commas first |
| reactors (your own programs that AXIAM asks before it acts) | They are now asked at more occasions, also at each token refresh, and write more lines to the audit log |
| SCIM or an LDAP directory | People get a mail when their password or address is changed that way. Tell them before a bulk change |
| certificate requests with more than a common name | `O` and `OU` are certified only when they are the names of the organization and the tenant |
| scripts that remove roles or delete users | Removing a role that is not there is now a `404`. Users are deleted with `DELETE`, no longer with a status |
| user changes to e-mail, second factor or passkey through the API | The request must carry `current_password` |

**Your users will notice** a mail when their password changes. Once, during the upgrade, somebody
who is in the middle of a sign-in may have to start it again.

---

## What was rehearsed, and what was not

On 2026-12-27, in a closed test system with a made-up domain, a private certificate authority and
stand-ins for Let's Encrypt, SSH and systemd. The images of 1.7.1 were the real ones (checked by
their digest). The new server was a debug build of the release's code; the new console was built
from the same code and served by the web server of the 1.7.1 image. Compose files and scripts were
the real ones. The data: an organization, a tenant, an administrator, a user with password and
authenticator app, an OAuth2 client and a webhook.

"All checks" means: issuer, signing key, sessions and refresh tokens from before, client
credentials, sign-in with password and with the app's code, the browser flow, audit log, webhook.

| Tried | Result |
|---|---|
| Upgrade from 1.7.1, with `PASSWORD_HASH_1_7_COMPAT="true"` | worked. Migrations v129 to v145 ran on the data of 1.7.1; all checks green |
| Creating an organization, before and after `DEPLOYMENT_OPERATORS` was set | refused with a `403` that names the caller's ID; then worked |
| Wrong values in the three settings | the installer refuses them; the server itself refuses to start with them |
| `rollback --keep-data 1.7.1` | worked, all checks green. Users, a client, a provider and a webhook secret written by the new server were still there, and those users could sign in |
| Upgrade again after that | worked |
| `rollback <archive>` | worked: what was written after the backup was gone, and sessions from after it were refused |
| Upgrade with `"false"`, a sign-in, then `rollback --keep-data` | **sign-ins failed on 1.7.1, as announced.** `rollback <archive>` then brought them back |
| Wrong shares; an archive that did not reach the PC | each stopped the upgrade before the new release started; after the second one, `./run.sh up` brought 1.7.1 back |
| A damaged archive, and a file that is no archive | refused |
| `rebuild <archive>`: containers, volumes and files of the VM deleted, then rebuilt from the archive, with 1.7.1 and with the new release | worked, all checks green, sessions included. Its steps are in the runbook, [§13.3](../../claude_dev/axiam-tech-vm-runbook.md#133-backups) |

**The encryption format** has only been tried against stand-ins for docker, SSH and the server
(`tests/encrypt_format_test.sh`), never with a real 1.9 server.

**Not tried:**

- a large database. The first start of the new release then takes longer, because it builds two
  indexes over users and groups;
- a real VM, and there the first stages of `rebuild` (base system, Docker, Caddy), which are those
  of the first installation;
- the delivery of a webhook with its two signatures. The test system could not offer a certificate
  that the server trusts;
- the new console by hand: its page, scripts and styles were loaded, not clicked through. Step 5 does
  that;
- the published images of the new release, which did not exist yet.
