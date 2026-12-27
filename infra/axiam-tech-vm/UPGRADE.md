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

Read the upgrade notes in [`docs/deployment/README.md`](../../docs/deployment/README.md), section
"Upgrading to the release with the 2026-12 security-audit fixes". Entries marked **act** need
something from you. [Below](#what-the-step-from-171-changes-on-this-vm) is what they mean for this VM.

## Step 2: decide three settings

They go into `host/install.env`. All three are optional for the server. The first one is asked for
when you come from 1.7, because it cannot be decided afterwards.

**`PASSWORD_HASH_1_7_COMPAT`: do you want to be able to go back without losing data?**
AXIAM stores a password as a hash, a value from which the password cannot be read back. The new
release writes a new form of it, and 1.7.1 cannot read that form. Whoever signs in with a password
on the new release would then be locked out after a return to 1.7.1.

```bash
PASSWORD_HASH_1_7_COMPAT="true"
```

With `true`, the old form is kept, and it is no weaker than it is today. This is the recommended
choice for the first days. [Step 6](#step-6-some-days-later-close-the-way-back) removes it. With
`false`, the only way back is the backup. This VM is concerned: its Vault holds a *pepper*, the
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
- Do not change users, clients or certificates during the upgrade.

## Step 4: upgrade

```bash
./run.sh upgrade <version>
```

It asks you to type `upgrade`, and then does three things.

**1. Prepare. AXIAM keeps running.** It verifies the signature of the release tag, downloads the
images and tests the renewal of the TLS certificate.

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
4. **Read the warnings** that the checks printed at the end. These are normal on this VM:

   | Warning | Meaning |
   |---|---|
   | `AXIAM__AUTH__PASSWORD_HASH_1_7_COMPAT=true: …` | You chose `true` in step 2. It goes with step 6 |
   | `No deployment operator, so nobody can create an organization` | `DEPLOYMENT_OPERATORS` is empty |
   | `Storage engine could NOT be attested` | SurrealDB cannot tell AXIAM how it stores data. This VM stores it on disk |
   | `gRPC STRICT REVOCATION enabled` | Part of the high-security profile |
   | `this credential was read from the environment` | The database and broker passwords come from `docker/.secrets`, as before |

   A warning that is not in this list deserves a look at the upgrade notes.
5. From your PC: `./run.sh check-ports`.
6. **Certification.** The release changes OAuth2 and OpenID Connect code. The certified result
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
Delete that file when you are done with it. If the restore stops half way, run the same command
again.

After going back, set your PC's checkout back too, once you have no more need of `rollback`: 1.7.1
does not have these scripts.

---

## When something goes wrong

Look at the server's own words first. They usually name the reason:

```bash
./run.sh ssh docker logs --tail 40 axiam-server
```

| What you see | What it means | What to do |
|---|---|---|
| "The preparation failed" or "No good backup, so no upgrade" | The database is unchanged | Read the lines above. AXIAM down? `./run.sh up`. Then try again |
| "axiam-server is not healthy after 3 minutes" | The first start takes longer, or failed | Read the log. If it still migrates, wait, then `./run.sh install --only verify` |
| `Another instance holds the migration lease; waiting for it` | An earlier start was cut off during a migration | Wait. It goes on by itself after five minutes at most |
| The log names an `AXIAM__…` setting and the server restarts again and again | It refuses a value | Correct `host/install.env`, then `./run.sh install --from config` |
| `Migration v… is not recorded but …` | The database is not in the state this release expects | Do not repair it by hand under time pressure: restore the backup |
| "Vault is SEALED", or AXIAM down after a reboot | Vault was restarted | `./run.sh up`, and three shares |
| Some checks failed, but AXIAM works | One check of the list is red | Read which one, then `./run.sh install --only verify` |

You may run `./run.sh upgrade <version>` again at any time. It takes another backup first. That one
may already hold the new database structure, so **for going back use the archive whose name begins
with the old release**, `axiam-1.7.1-…`.

---

## What the step from 1.7.1 changes on this VM

The full list is in the upgrade notes (step 1). From it, for this VM:

**No action needed**

- *Vault*: no new secret and no new policy. Nothing has to be seeded again.
- *Compose files*: one new temporary directory in memory for a list of public certificates.
  SurrealDB, RabbitMQ and Vault keep their versions and are not restarted by the upgrade itself.
  The backup restarts SurrealDB.
- *Client certificates on port 8443*: the list in `client-ca.pem` is yours, and AXIAM does not
  write to it.
- Notes about several servers side by side ("replicas", "rolling upgrade"): this VM has one.

**Look at it if you use it**

| You use … | Then |
|---|---|
| a script that creates organizations | It must sign in as an operator (step 2) through `/api/v1/auth/login`. A token of an OAuth2 client no longer works for this |
| "Sign in with …" providers | People can now link and unlink providers themselves, and are offered a link when the address already has an account. If a company's provider is meant to be the only way in, read "Federation and account linking" in the notes: removing somebody there may no longer be enough |
| webhooks | Deliveries carry a second signature. The AXIAM SDKs of 1.7.1 accept it. A receiver of your own that compares the whole `X-Axiam-Signature` header must split it at the commas first |
| reactors (your own programs that AXIAM asks before it acts) | They are now asked at more occasions, also at each token refresh |
| SCIM or an LDAP directory | People get a mail when their password or address is changed that way. Tell them before a bulk change |
| certificate requests with extra extensions | They are refused; the answer names the extension |
| user changes to e-mail, second factor or passkey through the API | The request must carry `current_password` |

**Your users will notice** a mail when their password changes. Once, during the upgrade, somebody
who is in the middle of a sign-in may have to start it again.

---

## What was rehearsed, and what was not

On 2026-12-27, in a closed test system with a made-up domain, a private certificate authority and
stand-ins for Let's Encrypt, SSH and systemd. The images were the real ones of 1.7.1 (checked by
their digest), and the compose files and these scripts the real ones too. The data: an
organization, a tenant, an administrator, a user with password and authenticator app, an OAuth2
client and a webhook.

| Tried | Result |
|---|---|
| Install 1.7.1 with its own `run.sh` | worked, all checks green |
| Backup, with the test of the database copy and of Vault's | worked |
| Wrong shares; an archive that did not reach the PC | each stopped the upgrade before the new release started; after the second one, `./run.sh up` brought 1.7.1 back |
| A damaged archive, and a file that is no archive | refused |
| The steps of `upgrade`, with the images of 1.7.1 under a new version number | worked; Vault, SurrealDB and RabbitMQ kept their containers. The check for the migrations failed, as it must: these images bring none. Everything written before, sessions included, was still there |
| `rollback <archive>` | worked: an account made after the backup was gone. Sign-in with password and code, client credentials, issuer, signing key and webhook as before. Sessions and refresh tokens from before the backup worked; those from after it were refused, and the audit log ended at the backup |
| `rollback --keep-data`: 1.7.1 on the new database structure, put in place by hand | worked, with the same checks |

**Open until the release** (`TODO(final)`, the only such note; delete this list when done):

- The new server itself has not yet run in this rehearsal: not its migrations, not its checks, and
  not the return to 1.7.1 with data the new server wrote.
- A setting per sign-in provider (whether the provider manages the accounts) is being added. If it
  has to be set before or right after the upgrade, add it to step 2 or step 5.
- Never tried: rebuilding a lost VM from an archive, and an upgrade with a large database.
