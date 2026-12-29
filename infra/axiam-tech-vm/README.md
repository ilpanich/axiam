# `infra/axiam-tech-vm/`: the axiam.tech VM, from nothing to a running OP

The executable half of
[`claude_dev/axiam-tech-vm-runbook.md`](../../claude_dev/axiam-tech-vm-runbook.md). The runbook
argues every choice; this directory carries them out. Everything here runs **from your PC**
through `run.sh`.

```
run.sh                         the only entry point (./run.sh help)
tofu/vm/                       stage 1: instance, security group, persistent public port (OpenStack)
tofu/vm/modules/sizing/        refuses a flavor below 4 GiB RAM / 20 GB disk
tofu/dns/                      stage 2: A records and CAA in Cloudflare, DNS-only
host/install.sh                runs ON the VM: base system → Docker → Caddy → release checkout
                               → Let's Encrypt → Caddyfile → stack + Vault → systemd → checks
host/axiam-tech-up             runs ON the VM: bring-up, unseal, certification window, tenant
host/axiam-tech-data           runs ON the VM: backup, its test, restore, rebuild, list of accounts
host/stack-versions.env        the SurrealDB, RabbitMQ and Vault versions of upgrade-stack
host/vault.hcl                 Vault's configuration from upgrade-stack on
host/axiam-install-cert        runs ON the VM: certbot deploy hook (Caddy + server, SIGHUP)
host/*.tmpl, window.override.yml   files install.sh renders onto the VM
host/at-rest.sh                runs ON the VM: rules for the 1.9 encryption format (AT_REST_FORMAT)
host/install.env.example       the installer's settings (no secrets)
tests/encrypt_format_test.sh   the encryption-format switch, with docker, ssh and the server faked
UPGRADE.md                     how to move the running VM to a new release, and back
UPGRADE-STACK.md               how to replace SurrealDB, RabbitMQ or Vault without a new release, and back
```

## The whole sequence

```bash
cd infra/axiam-tech-vm
```

```bash
cp tofu/vm/example.tfvars tofu/vm/axiam-tech.auto.tfvars && cp tofu/dns/example.tfvars tofu/dns/axiam-tech.auto.tfvars && cp host/install.env.example host/install.env
```

Edit the three files (your IP for SSH, the Cloudflare Zone ID and `ca = "letsencrypt"`, the two
e-mail addresses and the release-key fingerprint). Then:

```bash
source ~/Downloads/<project>-openrc.sh && ./run.sh vm apply
```

```bash
read -rs CLOUDFLARE_API_TOKEN && export CLOUDFLARE_API_TOKEN && ./run.sh dns apply && ./run.sh check-dns
```

```bash
./run.sh install
```

`install` copies `host/` to the VM and runs `install.sh` under `sudo` in an SSH terminal. It
stops **once**, to show the five Vault unseal shares; it continues when you type
`I HAVE SAVED THEM`. Re-running it is safe: every stage checks what is already done, and
`./run.sh install --from <stage>` resumes after a failure.

What is left to you afterwards is what cannot be scripted without handing a script a password:
`/bootstrap` in the browser and the admin's passkey (runbook §9.6), then the certification
(runbook §11). After any reboot: `./run.sh up`, and three shares.

## Upgrading, backing up, going back

**[UPGRADE.md](UPGRADE.md) is the step-by-step guide.** Please read it before the first of these:

```bash
./run.sh backup                          # copy, test the copy, bring it to this PC
./run.sh upgrade --dry-run <version>     # what an upgrade would do; changes nothing
./run.sh upgrade <version>               # backup included; stops if the backup is not proven
./run.sh upgrade --encrypt-new-format [<version>]  # and switch to the 1.9 encryption format
./run.sh upgrade --encrypt-old-format    # back to the 1.8 form, before a rollback to 1.8
./run.sh rollback <archive>              # the old release with the backed-up database
./run.sh rollback --keep-data <version>  # the old release with the present database
./run.sh rebuild <archive>               # the VM is lost: fill a new, empty one
```

SurrealDB, RabbitMQ and Vault have their own guide, [UPGRADE-STACK.md](UPGRADE-STACK.md), and need no
new AXIAM release:

```bash
./run.sh upgrade-stack --dry-run         # what it would replace; changes nothing
./run.sh upgrade-stack [component...]    # surrealdb, rabbitmq, vault; default: all
./run.sh rollback-stack [component...]   # the earlier version with its own data
```

A backup needs three Vault shares and stops AXIAM for about as long as copying and testing takes.
It lies in `~/axiam-infra/backups/axiam-tech/` (another place: `AXIAM_TECH_BACKUP_DIR`), readable
by you only. It is a secret like the VM itself.

## Credentials

| What | Where it lives | Never in |
|---|---|---|
| OpenStack | your sourced openrc (`OS_*`) | tfvars, state, repo |
| Cloudflare token (`Zone.DNS:Edit`, axiam.tech only) | `CLOUDFLARE_API_TOKEN`, read with `read -rs` | tfvars, state, repo, shell history |
| Vault unseal shares | five separate places of your choice | the VM, its snapshots, this repo |
| Vault root token | nowhere: revoked at the end of the first run | — |
| TLS private key | the VM (`/etc/letsencrypt`) | anywhere else |
| Release-signing key | your keyring; only the **public** key is copied to the VM | — |

State is local and outside the repository: `~/axiam-infra/state/axiam-tech/{vm,dns}/`.

## Tests

```bash
./run.sh vm test && ./run.sh dns test && bash tests/encrypt_format_test.sh
```

Offline (mocked providers): 8 runs for the VM stage, 5 for DNS. The third runs the real scripts
against stand-ins for the VM, docker and the server. `shellcheck` covers
`run.sh`, `host/*` and `tests/*` with no findings. Backup, upgrade, both ways back and the rebuild were rehearsed in a
closed test system; [UPGRADE.md](UPGRADE.md#what-was-rehearsed-and-what-was-not) lists what was
tried and what was not. `host/axiam-tech-up` was run against the real v1.5.6
stack in a disposable Docker host (runbook §9.3, "Tested"). The stages that need a real VM and
real DNS run for the first time on the VM itself, where `install.sh`'s `verify` stage checks
them.
