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
host/axiam-install-cert        runs ON the VM: certbot deploy hook (Caddy + server, SIGHUP)
host/*.tmpl, window.override.yml   files install.sh renders onto the VM
host/install.env.example       the installer's settings (no secrets)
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
./run.sh vm test && ./run.sh dns test
```

Offline (mocked providers): 8 runs for the VM stage, 5 for DNS. `shellcheck` covers
`run.sh` and `host/*` with no findings. `host/axiam-tech-up` was run against the real v1.5.6
stack in a disposable Docker host (runbook §9.3, "Tested"). The stages that need a real VM and
real DNS run for the first time on the VM itself, where `install.sh`'s `verify` stage checks
them.
