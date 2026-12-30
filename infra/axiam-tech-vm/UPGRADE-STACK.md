# Upgrading SurrealDB, RabbitMQ and Vault

This guide replaces the three third-party components of the running axiam.tech VM **without a new
AXIAM release**. The AXIAM images, the release checkout and the settings stay as they are. For a new
AXIAM release, see [UPGRADE.md](UPGRADE.md).

The versions are in [`host/stack-versions.env`](host/stack-versions.env), with the digest of each
image. They are the ones this procedure was rehearsed with, and the VM gets exactly those.

**The short version**, from your PC, in `infra/axiam-tech-vm`:

```bash
./run.sh upgrade-stack --dry-run         # changes nothing
./run.sh upgrade-stack                   # all three
./run.sh upgrade-stack vault             # or one at a time
./run.sh rollback-stack                  # only if you must go back
```

You need SSH access, `host/install.env` and **three of the five Vault shares**. AXIAM does not answer
from the backup until the end: announce 30 minutes. Sessions, tokens and passkeys stay valid.

## Step 1: look

```bash
./run.sh upgrade-stack --dry-run
```

It prints what runs, what would replace it, and stops if the VM runs an AXIAM release older than the
versions were tested with. Before you go on: close the certification window
(`./run.sh up --window off`), and have about 1 GB of free disk on the VM (`./run.sh ssh df -h /`).

## Step 2: upgrade

```bash
./run.sh upgrade-stack
```

1. **Prepare. AXIAM keeps running.** Settings and scripts are copied, the images are pulled.
2. **Back up. AXIAM stops here.** The same backup as in UPGRADE.md, with three shares. The copy is
   tried twice: with the versions that run now, and with the **new** SurrealDB and Vault. If the new
   ones cannot read your data, you learn it here, before anything is replaced.
3. **Replace.** Each component is stopped and its volume copied on the VM
   (`~/axiam-tech-backups/stack-<time>/`, the three newest are kept). Then the new versions start.
   Vault comes back sealed: **type three shares again.** The checks of `install.sh` follow.

If step 1 or 2 fails, no component was replaced; `./run.sh up` starts AXIAM if it does not answer.

What is particular to each:

| | What the script takes care of |
|---|---|
| RabbitMQ | It keeps its data under the container's host name, which is random. The new container gets the old name; otherwise it would start **empty**, and waiting mail and webhooks would be lost without a message. A broker older than 4.2 is started once on 4.2 in between, as RabbitMQ requires |
| Vault | 2.x cannot lock memory and would not start with the release's `vault.hcl`, and it asks for a token before it makes a root token, which `./run.sh backup` needs. The VM uses [`host/vault.hcl`](host/vault.hcl) from then on, which settles both |
| SurrealDB | Nothing. It moves its files to its own format at the first start |

## Step 3: the checks only you can do

1. Sign in at `https://id.axiam.tech`, and to one application that uses AXIAM.
2. Read the audit log in the console: your sign-in must be in it.
3. **Certification.** The certified AXIAM image is unchanged, but its surroundings are not. Note the
   new component versions with the conformance results.

`./run.sh upgrade <version>` keeps these versions: they win over the ones a later AXIAM release names.

## Going back

```bash
./run.sh rollback-stack                  # everything the last upgrade-stack replaced
./run.sh rollback-stack vault            # or one component
```

Putting only an older image back is not safe: the new versions change the files they find, and none
of the three promises that an older one can read them. So this restores the **copy of the volume
together with the version that wrote it**. What the component stored since then is lost:

| Component | Lost |
|---|---|
| surrealdb | accounts, passwords, second factors, clients, consents, audit records. Sessions started or refreshed since then end: those people sign in again |
| rabbitmq | messages still waiting in a queue |
| vault | the keys of certificate authorities created since then (they are then unusable), and changed secrets |

So go back soon or not at all, and only with the component that causes the trouble. The present data
is kept as `~/axiam-tech-backups/replaced-…`. If AXIAM itself was upgraded in the meantime, the
database cannot go back this way: use `./run.sh rollback <archive>`.

If the **encryption format** was switched in the meantime (`./run.sh upgrade --encrypt-new-format`,
AXIAM 1.9), an earlier copy of the database can hold values in the old form. AXIAM then starts with
`envelope`, which reads both forms, also where `envelope_only` was set. Run
`./run.sh upgrade --encrypt-new-format` again to finish.

If you **changed an encryption key** in the meantime and re-encrypted with `axiam-server rekey`, go
back with `vault` **and** `surrealdb` together, or with neither. With only one of them, the keys in
Vault do not fit the values in the database, and AXIAM cannot read its stored secrets.

## Moving to a newer version later

Change the line in `host/stack-versions.env` (tag **and** digest: `docker buildx imagetools inspect
<image>`), read the component's release notes, and rehearse. For SurrealDB there is one more
condition: AXIAM's single-use codes and tokens rely on behaviour SurrealDB does not guarantee, so the
version needs a passing entry in
[`tools/surreal-race-probe/RESULTS.md`](../../tools/surreal-race-probe/RESULTS.md).

## What was rehearsed, and what was not

On 2026-12-29, in a closed test system with a made-up domain and a private certificate authority. The
AXIAM 1.8.0 images were the published ones. "All checks" means: issuer, a session from before and its
refresh, sign-in of an administrator and a user, client credentials, a certificate authority from
before and a new one, a new user, the audit log, a queued message, and AXIAM's queue consumers.

| Tried | Result |
|---|---|
| AXIAM 1.8.0 on SurrealDB 4.1.5 and RabbitMQ 4.4.2, with the browser tests of the release | 238 passed, 1 is skipped by the suite itself |
| `upgrade-stack` from SurrealDB 4.0.0, RabbitMQ 4.0.9 (by way of 4.2.9) and Vault 1.20.4 | worked, all checks green |
| The same in two parts: `vault`, then `surrealdb rabbitmq` | worked, all checks green |
| `rollback-stack vault`, then `rollback-stack` for the rest | worked. A session refreshed after the copy had ended, as announced |
| A wrong share | stopped before anything was replaced; AXIAM kept running |
| A failure after RabbitMQ's step in between | its data was put back; `./run.sh up` brought AXIAM back, all checks green |
| Two commands at the same time | the second is refused |
| On the new versions: `backup`, and the parts of `rollback <archive>` and `rebuild <archive>` that run on the VM (`axiam-tech-data restore`, `rebuild`) | worked. As before, a backup does not hold waiting broker messages |
| `./run.sh up` and `install --from config` afterwards | the new versions stay |

**Not tried:** the real VM; a database of a real size (the test had about 1,200 rows), so the time it
takes is unknown; `./run.sh upgrade` to a later AXIAM release after `upgrade-stack`; the OPAQUE sign-in in the browser tests; passkeys and social login.
