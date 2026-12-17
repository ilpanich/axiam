#!/usr/bin/env bash
# The axiam.tech VM and its DNS, from your own machine.
#
#   ./run.sh vm  init|plan|apply|output|test      OpenTofu, stage 1: the VM (OpenStack)
#   ./run.sh vm  destroy-instance                 delete the instance, KEEP the public port
#   ./run.sh dns init|plan|apply|output|test      OpenTofu, stage 2: the records (Cloudflare)
#   ./run.sh dns destroy                          remove the records this stage created
#   ./run.sh install [--from|--only <stage>]      install everything on the VM (host/install.sh)
#   ./run.sh upgrade <version>                    move the VM to a release, e.g. 1.5.7 (runbook §13.2)
#   ./run.sh up [args...]                         run axiam-tech-up on the VM (unseal, window, tenant)
#   ./run.sh ssh [command...]                     SSH to the VM
#   ./run.sh check-dns                            compare public DNS with the VM's address
#   ./run.sh check-ports                          from outside: only 22, 80, 443 and 8443 answer
#
# Credentials come from the environment and nothing here stores them:
#   stage 1: the Infomaniak openrc   (source ~/Downloads/<project>-openrc.sh)
#   stage 2: CLOUDFLARE_API_TOKEN    (Zone.DNS:Edit on axiam.tech only; runbook §6.1)
# State lives OUTSIDE the repository (~/axiam-infra/state/axiam-tech/{vm,dns}/).
#
# The operator guide: claude_dev/axiam-tech-vm-runbook.md.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STATE_ROOT="${AXIAM_TOFU_STATE_DIR:-$HOME/axiam-infra/state}/axiam-tech"
SSH_USER="${AXIAM_TECH_VM_USER:-ubuntu}"

say()  { printf '→ %s\n' "$*"; }
ok()   { printf '✓ %s\n' "$*"; }
die()  { printf '✗ %s\n' "$*" >&2; exit 1; }
usage() { sed -n '2,20p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit "${1:-1}"; }

if command -v tofu >/dev/null 2>&1; then TF=tofu
elif command -v terraform >/dev/null 2>&1; then TF=terraform
else TF=""; fi

tf() { # tf <stage> args...
    local stage="$1"; shift
    [[ -n "$TF" ]] || die "Neither \`tofu\` nor \`terraform\` is on PATH (OpenTofu >= 1.6)."
    (cd "$HERE/tofu/$stage" && "$TF" "$@")
}

ensure_init() { # ensure_init <stage>
    local stage="$1" dir="$STATE_ROOT/$1"
    mkdir -p "$dir"; chmod 700 "$dir"
    if [[ ! -d "$HERE/tofu/$stage/.terraform" ]] || [[ ! -f "$HERE/tofu/$stage/.terraform/terraform.tfstate" ]]; then
        say "$TF init ($stage)"
        tf "$stage" init -input=false -reconfigure -backend-config="path=$dir/terraform.tfstate"
    fi
}

need_tfvars() {
    [[ -f "$HERE/tofu/$1/axiam-tech.auto.tfvars" ]] || die "No tofu/$1/axiam-tech.auto.tfvars. Start from the example:
      cp $HERE/tofu/$1/example.tfvars $HERE/tofu/$1/axiam-tech.auto.tfvars"
}

need_openstack() {
    [[ -n "${OS_AUTH_URL:-}${OS_CLOUD:-}" ]] || die "No OpenStack credentials in this shell. Source your project's openrc first:
      source ~/Downloads/<project>-openrc.sh"
}

need_cloudflare() {
    [[ -n "${CLOUDFLARE_API_TOKEN:-}" ]] || die "CLOUDFLARE_API_TOKEN is not set. Read it without echoing it (runbook §6.1):
      read -rs CLOUDFLARE_API_TOKEN && export CLOUDFLARE_API_TOKEN"
}

vm_out() { # vm_out <name>: one output of stage 1, or die
    local v
    ensure_init vm >/dev/null
    v="$(tf vm output -raw "$1" 2>/dev/null)" || true
    [[ -n "$v" && "$v" != *Warning* ]] || die "Stage 1 has no output '$1' ($STATE_ROOT/vm). Run ./run.sh vm apply first."
    printf '%s' "$v"
}

# image_published <image> <tag>: the tag exists on ghcr.io with a linux/amd64
# image (the VM's architecture). Anonymous pull token: the images are public.
image_published() {
    local repo="ilpanich/axiam/$1" token manifest
    token="$(curl -fsS "https://ghcr.io/token?scope=repository:$repo:pull" \
        | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')" || return 1
    manifest="$(curl -fsS -H "Authorization: Bearer $token" \
        -H 'Accept: application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json' \
        "https://ghcr.io/v2/$repo/manifests/$2" 2>/dev/null)" || return 1
    # A single-platform manifest has no list to read: accept it, the pull will
    # refuse a wrong architecture loudly anyway.
    python3 -c '
import json, sys
d = json.load(sys.stdin)
ms = d.get("manifests")
sys.exit(0 if ms is None or any(m.get("platform", {}).get("os") == "linux" and m.get("platform", {}).get("architecture") == "amd64" for m in ms) else 1)
' <<<"$manifest"
}

(( $# >= 1 )) || usage 1
CMD="$1"; shift

case "$CMD" in
    vm)
        (( $# >= 1 )) || usage 1
        sub="$1"; shift
        case "$sub" in
            init)   mkdir -p "$STATE_ROOT/vm"; chmod 700 "$STATE_ROOT/vm"
                    tf vm init -input=false -reconfigure -backend-config="path=$STATE_ROOT/vm/terraform.tfstate" "$@" ;;
            plan|apply)
                    need_openstack; need_tfvars vm; ensure_init vm
                    tf vm "$sub" "$@"
                    [[ "$sub" == apply ]] && ok "Next: ./run.sh dns plan, then ./run.sh dns apply (runbook §6)" ;;
            output) ensure_init vm >/dev/null; tf vm output "$@" ;;
            test)   tf vm init -input=false -backend=false >/dev/null; tf vm test "$@" ;;
            destroy-instance)
                    need_openstack; ensure_init vm
                    printf 'Delete the instance and its local disk (the public port and address stay). Type YES: '
                    read -r reply; [[ "$reply" == YES ]] || die "Aborted."
                    tf vm destroy -target=openstack_compute_instance_v2.this "$@" ;;
            *) usage 1 ;;
        esac
        ;;
    dns)
        (( $# >= 1 )) || usage 1
        sub="$1"; shift
        case "$sub" in
            init)   mkdir -p "$STATE_ROOT/dns"; chmod 700 "$STATE_ROOT/dns"
                    tf dns init -input=false -reconfigure -backend-config="path=$STATE_ROOT/dns/terraform.tfstate" "$@" ;;
            plan|apply|destroy)
                    need_cloudflare; need_tfvars dns
                    ipv4="$(vm_out ipv4)"
                    ensure_init dns
                    tf dns "$sub" -var "ipv4=$ipv4" "$@"
                    [[ "$sub" == apply ]] && ok "Next: ./run.sh check-dns (propagation), then runbook §8" ;;
            output) ensure_init dns >/dev/null; tf dns output "$@" ;;
            test)   tf dns init -input=false -backend=false >/dev/null; tf dns test "$@" ;;
            *) usage 1 ;;
        esac
        ;;
    install)
        cfg="$HERE/host/install.env"
        [[ -f "$cfg" ]] || die "No host/install.env. Start from the example:
      cp $HERE/host/install.env.example $cfg"
        # shellcheck source=/dev/null
        fpr="$(source "$cfg" && printf '%s' "${TAG_SIGNING_KEY_FPR:-}")"
        [[ -n "$fpr" ]] || die "host/install.env: set TAG_SIGNING_KEY_FPR (the key that signs release tags)."
        command -v gpg >/dev/null || die "gpg is not installed on this machine."
        ip="$(vm_out ipv4)"
        stage="$(mktemp -d)"; trap 'rm -rf "$stage"' EXIT
        cp "$HERE"/host/{install.sh,install.env,axiam-tech-up,axiam-install-cert,Caddyfile.tmpl,compose.override.yml.tmpl,window.override.yml} "$stage/"
        gpg --batch --export --armor "$fpr" > "$stage/release-key.asc"
        [[ -s "$stage/release-key.asc" ]] || die "Your keyring has no public key $fpr."
        say "Copying the installer to $SSH_USER@$ip:~/axiam-tech-installer/"
        ssh "$SSH_USER@$ip" 'rm -rf ~/axiam-tech-installer && mkdir -m 700 ~/axiam-tech-installer'
        scp -q "$stage"/* "$SSH_USER@$ip:axiam-tech-installer/"
        exec ssh -t "$SSH_USER@$ip" sudo bash axiam-tech-installer/install.sh "$@"
        ;;
    upgrade)
        (( $# == 1 )) || usage 1
        ver="${1#v}"
        [[ "$ver" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]] || die "Not a release version: $1 (e.g. 1.5.7)."
        cfg="$HERE/host/install.env"
        [[ -f "$cfg" ]] || die "No host/install.env (runbook §9.1)."
        grep -q '^AXIAM_TAG=' "$cfg" && grep -q '^AXIAM_IMAGE_TAG=' "$cfg" \
            || die "host/install.env sets neither AXIAM_TAG nor AXIAM_IMAGE_TAG on a line of its own."
        # shellcheck source=/dev/null
        cur="$(source "$cfg" && printf '%s' "${AXIAM_IMAGE_TAG:-}")"
        # shellcheck source=/dev/null
        [[ -n "$(source "$cfg" && printf '%s' "${TAG_SIGNING_KEY_FPR:-}")" ]] \
            || die "host/install.env: set TAG_SIGNING_KEY_FPR first; nothing was changed."
        # Before anything changes: a release whose images are still building
        # would leave the VM pointing at a tag it cannot pull.
        for img in server frontend; do
            image_published "$img" "$ver" \
                || die "ghcr.io/ilpanich/axiam/$img:$ver is not published for linux/amd64 (yet?). Wait for the Release workflow; nothing was changed."
            ok "ghcr.io/ilpanich/axiam/$img:$ver is published"
        done
        cp -p "$cfg" "$cfg.bak"
        sed -i -e "s|^AXIAM_TAG=.*|AXIAM_TAG=\"v$ver\"|" -e "s|^AXIAM_IMAGE_TAG=.*|AXIAM_IMAGE_TAG=\"$ver\"|" "$cfg"
        ok "host/install.env: ${cur:-?} → $ver (previous file: host/install.env.bak)"
        say "Upgrade notes, if this release has any: claude_dev/release-$ver-upgrade-notes.md"
        # The same path as a manual upgrade: verify the signed tag, re-render
        # the configuration and the edge, restart the stack, run the checks.
        exec "$0" install --from checkout
        ;;
    up)
        exec ssh -t "$SSH_USER@$(vm_out ipv4)" axiam-tech-up "$@"
        ;;
    check-ports)
        command -v nc >/dev/null || die "nc is not installed (netcat-openbsd)."
        ip="$(vm_out ipv4)"; rc=0
        for p in 22 80 443 8443; do
            if nc -z -w 3 "$ip" "$p" 2>/dev/null; then ok "$p open"; else printf '✗ %s should answer\n' "$p"; rc=1; fi
        done
        for p in 2019 5671 5672 8000 8081 8090 8200 15672 50051; do
            if nc -z -w 3 "$ip" "$p" 2>/dev/null; then printf '✗ %s answers: it must not\n' "$p"; rc=1; else ok "$p closed"; fi
        done
        v6="$(tf vm output -raw ipv6 2>/dev/null || true)"
        if [[ -n "$v6" && "$v6" != *Warning* ]]; then
            if nc -6 -z -w 3 "$v6" 8443 2>/dev/null; then printf '✗ 8443 answers over IPv6 (runbook §1.4)\n'; rc=1; else ok "8443 closed over IPv6"; fi
        fi
        exit "$rc"
        ;;
    ssh)
        exec ssh -t "$SSH_USER@$(vm_out ipv4)" "$@"
        ;;
    check-dns)
        command -v dig >/dev/null || die "dig is not installed (dnsutils / bind-utils)."
        want="$(vm_out ipv4)"; rc=0
        for host in id.axiam.tech axiam.tech www.axiam.tech; do
            got="$(dig +short A "$host" @1.1.1.1 | tail -1)"
            if [[ "$got" == "$want" ]]; then ok "$host A $got"; else printf '✗ %s A %s (want %s)\n' "$host" "${got:-<none>}" "$want"; rc=1; fi
        done
        aaaa="$(dig +short AAAA id.axiam.tech @1.1.1.1)"
        if [[ -z "$aaaa" ]]; then ok "id.axiam.tech has no AAAA (runbook §1.4)"; else printf '✗ id.axiam.tech AAAA %s: remove it (runbook §1.4)\n' "$aaaa"; rc=1; fi
        say "CAA: $(dig +short CAA axiam.tech @1.1.1.1 | tr '\n' ' ')"
        exit "$rc"
        ;;
    -h|--help|help) usage 0 ;;
    *) usage 1 ;;
esac
