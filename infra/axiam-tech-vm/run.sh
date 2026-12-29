#!/usr/bin/env bash
# The axiam.tech VM and its DNS, from your own machine.
#
#   ./run.sh vm  init|plan|apply|output|test      OpenTofu, stage 1: the VM (OpenStack)
#   ./run.sh vm  destroy-instance                 delete the instance, KEEP the public port
#   ./run.sh dns init|plan|apply|output|test      OpenTofu, stage 2: the records (Cloudflare)
#   ./run.sh dns destroy                          remove the records this stage created
#   ./run.sh install [--from|--only <stage>]      install everything on the VM (host/install.sh)
#   ./run.sh backup                               back up the VM's data, prove it, copy it here
#   ./run.sh upgrade [--dry-run] <version>        back up, then move the VM to a release (UPGRADE.md)
#   ./run.sh rollback <archive>                   go back: old release, database of the backup
#   ./run.sh rollback --keep-data <version>       go back: old release, present database
#   ./run.sh rebuild <archive>                    a lost VM: fill a new, empty one (runbook §13.3)
#   ./run.sh upgrade-stack [--dry-run] [component...]
#                                                 replace SurrealDB, RabbitMQ, Vault: versions of
#                                                 host/stack-versions.env, same AXIAM (UPGRADE-STACK.md)
#   ./run.sh rollback-stack [component...]        go back: data and version of before upgrade-stack
#   ./run.sh accounts                             user IDs of the organization-level accounts
#   ./run.sh up [args...]                         run axiam-tech-up on the VM (unseal, window, tenant)
#   ./run.sh ssh [command...]                     SSH to the VM
#   ./run.sh check-dns                            compare public DNS with the VM's address
#   ./run.sh check-ports                          from outside: only 22, 80, 443 and 8443 answer
#
# Credentials come from the environment and nothing here stores them:
#   stage 1: the Infomaniak openrc   (source ~/Downloads/<project>-openrc.sh)
#   stage 2: CLOUDFLARE_API_TOKEN    (Zone.DNS:Edit on axiam.tech only; runbook §6.1)
# State and backups live OUTSIDE the repository
# (~/axiam-infra/state/axiam-tech/{vm,dns}/, ~/axiam-infra/backups/axiam-tech/).
#
# The operator guide: claude_dev/axiam-tech-vm-runbook.md.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STATE_ROOT="${AXIAM_TOFU_STATE_DIR:-$HOME/axiam-infra/state}/axiam-tech"
SSH_USER="${AXIAM_TECH_VM_USER:-ubuntu}"

say()  { printf '→ %s\n' "$*"; }
ok()   { printf '✓ %s\n' "$*"; }
die()  { printf '✗ %s\n' "$*" >&2; exit 1; }
usage() { sed -n '2,30p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit "${1:-1}"; }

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

# ── the VM ──────────────────────────────────────────────────────────────────
VERSION_RE='^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$'
CFG="$HERE/host/install.env"
BACKUP_DIR="${AXIAM_TECH_BACKUP_DIR:-$HOME/axiam-infra/backups/axiam-tech}"

# shellcheck disable=SC2029  # the arguments are meant to expand here
vm_ssh() { local ip; ip="$(vm_out ipv4)"; ssh "$SSH_USER@$ip" "$@"; }
older()  { [[ "$1" != "$2" && "$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -1)" == "$1" ]]; }
confirm() { # confirm <expected> <prompt>
    local reply=""
    [[ -t 0 ]] || die "This needs a terminal."
    read -r -p "  $2" reply
    [[ "$reply" == "$1" ]] || die "Not confirmed. Nothing was changed."
}
need_install_env() {
    [[ -f "$CFG" ]] || die "No host/install.env. Start from the example:
      cp $HERE/host/install.env.example $CFG"
    [[ -n "$(install_env TAG_SIGNING_KEY_FPR)" ]] || die "host/install.env: set TAG_SIGNING_KEY_FPR (the key that signs release tags)."
    [[ "$(grep -cE '^AXIAM_(IMAGE_)?TAG=' "$CFG")" == 2 ]] \
        || die "host/install.env sets not both AXIAM_TAG and AXIAM_IMAGE_TAG, each on a line of its own."
}
# shellcheck source=/dev/null
install_env() { ( unset "$1"; source "$CFG" && printf '%s' "${!1:-}" ); }
value_or_none() { local v; v="$(install_env "$1")"; printf '%s' "${v:-none}"; }
set_version() {
    sed -i.bak -e "s|^AXIAM_TAG=.*|AXIAM_TAG=\"v$1\"|" -e "s|^AXIAM_IMAGE_TAG=.*|AXIAM_IMAGE_TAG=\"$1\"|" "$CFG"
    ok "host/install.env names $1"
}

vm_install() { # vm_install <install.sh args>
    local fpr ip
    need_install_env
    fpr="$(install_env TAG_SIGNING_KEY_FPR)"
    command -v gpg >/dev/null || die "gpg is not installed on this machine."
    ip="$(vm_out ipv4)"
    STAGE_DIR="$(mktemp -d)"; trap 'rm -rf "$STAGE_DIR"' EXIT
    cp "$HERE"/host/{install.sh,install.env,axiam-tech-up,axiam-tech-data,axiam-install-cert,Caddyfile.tmpl,compose.override.yml.tmpl,window.override.yml,vault.hcl} "$STAGE_DIR/"
    gpg --batch --export --armor "$fpr" > "$STAGE_DIR/release-key.asc"
    [[ -s "$STAGE_DIR/release-key.asc" ]] || die "Your keyring has no public key $fpr."
    say "Copying the installer to $SSH_USER@$ip:~/axiam-tech-installer/"
    ssh "$SSH_USER@$ip" 'rm -rf ~/axiam-tech-installer && mkdir -m 700 ~/axiam-tech-installer'
    scp -q "$STAGE_DIR"/* "$SSH_USER@$ip:axiam-tech-installer/"
    ssh -t "$SSH_USER@$ip" sudo bash axiam-tech-installer/install.sh "$@"
}

# axiam-tech-data is copied for every use: a VM installed before it existed has none.
vm_data() { # vm_data <axiam-tech-data args>
    local ip; ip="$(vm_out ipv4)"
    ssh "$SSH_USER@$ip" 'mkdir -p -m 700 ~/axiam-tech-installer'
    scp -q "$HERE"/host/{axiam-tech-data,stack-versions.env} "$SSH_USER@$ip:axiam-tech-installer/"
    ssh -t "$SSH_USER@$ip" bash axiam-tech-installer/axiam-tech-data "$@"
}

vm_backup() { # vm_backup <axiam-tech-data backup args>: the archive ends up in BACKUP_DIR
    local sum path here
    vm_data backup "$@"
    read -r sum path < <(vm_ssh bash axiam-tech-installer/axiam-tech-data latest)
    [[ "$sum" =~ ^[0-9a-f]{64}$ && -n "$path" ]] || die "The VM names no backup."
    here="$BACKUP_DIR/$(basename "$path")"
    mkdir -p "$BACKUP_DIR"; chmod 700 "$BACKUP_DIR"
    say "Bringing the backup here"
    ( umask 077 && scp -q "$SSH_USER@$(vm_out ipv4):$path" "$here" )
    chmod 600 "$here"
    [[ -s "$here" && "$(sha256sum "$here" 2>/dev/null || shasum -a 256 "$here")" == "$sum "* ]] || die "The copy in $here differs from the one on the VM. Remove it and try again."
    ok "$here ($(du -h "$here" | cut -f1)): the same as on the VM. It is a SECRET: keep it off shared disks."
}

archive_version() { # archive_version <archive>
    local v; v="$(tar -xOf "$1" ./MANIFEST 2>/dev/null | sed -n 's/^version=//p')"
    [[ "$v" =~ $VERSION_RE ]] || die "$1 is not an archive of ./run.sh backup."
    printf '%s' "$v"
}
send_archive() {
    say "Sending the archive"
    vm_ssh 'mkdir -p -m 700 axiam-tech-backups'
    scp -q "$1" "$SSH_USER@$(vm_out ipv4):axiam-tech-backups/"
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
                    if [[ "$sub" == apply ]]; then ok "Next: ./run.sh dns plan, then ./run.sh dns apply (runbook §6)"; fi ;;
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
                    if [[ "$sub" == apply ]]; then ok "Next: ./run.sh check-dns (propagation), then runbook §8"; fi ;;
            output) ensure_init dns >/dev/null; tf dns output "$@" ;;
            test)   tf dns init -input=false -backend=false >/dev/null; tf dns test "$@" ;;
            *) usage 1 ;;
        esac
        ;;
    install)
        vm_install "$@"
        ;;
    backup)
        vm_backup "$@"
        ;;
    data)   # what the other commands use: axiam-tech-data on the VM
        vm_data "$@"
        ;;
    accounts)
        vm_data accounts
        ;;
    upgrade)
        ver="" dry="" backup=1 vault=()
        while (( $# )); do
            case "$1" in
                --dry-run)        dry=1 ;;
                --without-backup) backup="" ;;
                --without-vault)  vault=(--without-vault) ;;
                -*) die "unknown argument: $1" ;;
                *)  [[ -z "$ver" ]] || usage 1; ver="${1#v}" ;;
            esac
            shift
        done
        [[ "$ver" =~ $VERSION_RE ]] || die "Not a release version: ${ver:-none given} (e.g. 1.5.7)."
        need_install_env
        # What really runs, not what install.env says.
        cur="$(vm_ssh "docker inspect --format '{{.Config.Image}}' axiam-server" | tr -d '\r')"; cur="${cur##*:}"
        [[ "$cur" =~ $VERSION_RE ]] || die "Cannot tell which release runs on the VM (./run.sh up --status)."
        older "$ver" "$cur" && die "The VM runs $cur, which is newer than $ver. Going back is ./run.sh rollback (UPGRADE.md)."
        # 1.7 cannot read the password hashes that 1.8 writes, so this is decided
        # before the first start, not after it.
        compat="$(install_env PASSWORD_HASH_1_7_COMPAT)"
        if older "$cur" 1.8.0 && ! older "$ver" 1.8.0 && [[ "$compat" != true && "$compat" != false ]]; then
            die "host/install.env: set PASSWORD_HASH_1_7_COMPAT to \"true\" or \"false\" first (UPGRADE.md, step 2).
      true:  you can still go back to $cur without locking people out. Recommended.
      false: once people have signed in on $ver, going back needs the backup."
        fi
        # Before anything changes: a release whose images are still building
        # would leave the VM pointing at a tag it cannot pull.
        for img in server frontend; do
            image_published "$img" "$ver" \
                || die "ghcr.io/ilpanich/axiam/$img:$ver is not published for linux/amd64 (yet?). Wait for the Release workflow; nothing was changed."
            ok "ghcr.io/ilpanich/axiam/$img:$ver is published"
        done
        cat <<PLAN

  Upgrade $cur → $ver
    PASSWORD_HASH_1_7_COMPAT  ${compat:-not set}
    DEPLOYMENT_OPERATORS      $(value_or_none DEPLOYMENT_OPERATORS)
    AMQP_AUTHZ_REPLY_QUEUES   $(value_or_none AMQP_AUTHZ_REPLY_QUEUES)

    1. prepare: verify the signed tag, pull the images, renewal dry run. AXIAM keeps running.
    2. $([[ -n "$backup" ]] && echo "backup: asks for 3 Vault shares, STOPS AXIAM, copies, checks, brings the copy here." || echo "NO BACKUP, as you asked.")
    3. start $ver, which migrates the database, and run the checks.
PLAN
        if [[ -n "$dry" ]]; then ok "Dry run: nothing was changed."; exit 0; fi
        confirm "upgrade" "Type upgrade to go on: "
        [[ -n "$backup" ]] || confirm "I ACCEPT NO WAY BACK" "Without a backup, a failed upgrade can cost every account. Type I ACCEPT NO WAY BACK: "
        set_version "$ver"
        # Each step is a call of run.sh and not a function call: `set -e` does not act
        # inside `function || ...`, so a failed backup would go unnoticed.
        "$HERE/run.sh" install --from checkout --until edge \
            || { set_version "$cur"; die "The preparation failed. AXIAM $cur keeps running; host/install.env names $cur again."; }
        if [[ -n "$backup" ]]; then
            "$HERE/run.sh" backup --leave-stopped ${vault[@]+"${vault[@]}"} \
                || { set_version "$cur"; die "No good backup, so no upgrade; host/install.env names $cur again.
      If AXIAM does not answer: ./run.sh up starts $cur."; }
        fi
        "$HERE/run.sh" install --from config \
            || die "The upgrade did not finish cleanly. Read the messages above, then UPGRADE.md, \"When something goes wrong\"."
        ok "The VM runs $ver. Now UPGRADE.md, step 5: the checks only you can do."
        ;;
    upgrade-stack)
        dry="" parts=()
        while (( $# )); do
            case "$1" in
                --dry-run) dry=1 ;;
                -*) die "unknown argument: $1" ;;
                *)  parts+=("$1") ;;
            esac
            shift
        done
        need_install_env
        cur="$(vm_ssh "docker inspect --format '{{.Config.Image}}' axiam-server" | tr -d '\r')"; cur="${cur##*:}"
        [[ "$cur" == "$(install_env AXIAM_IMAGE_TAG)" ]] \
            || die "The VM runs AXIAM ${cur:-?}, and host/install.env names $(install_env AXIAM_IMAGE_TAG). Settle that first (UPGRADE.md)."
        # shellcheck source=/dev/null
        min="$( source "$HERE/host/stack-versions.env"; printf '%s' "$STACK_AXIAM_MIN" )"
        ! older "$cur" "$min" || die "These versions were tested with AXIAM $min and later; the VM runs $cur. ./run.sh upgrade first."
        printf '\n  AXIAM %s stays. To replace:\n' "$cur"
        rc=0; vm_data stack-plan ${parts[@]+"${parts[@]}"} || rc=$?
        (( rc != 3 )) || exit 0
        (( rc == 0 )) || die "Nothing was changed."
        cat <<'PLAN'

    1. prepare: settings and images. AXIAM keeps running.
    2. backup: asks for 3 Vault shares, STOPS AXIAM, copies, tries the copy with the
       new versions as well, brings it here.
    3. copy each component's volume, replace it, start (Vault: 3 shares again), check.
PLAN
        if [[ -n "$dry" ]]; then ok "Dry run: nothing was changed."; exit 0; fi
        confirm "upgrade" "Type upgrade to go on: "
        "$HERE/run.sh" install --only config
        vm_data stack-pull ${parts[@]+"${parts[@]}"}
        "$HERE/run.sh" backup --leave-stopped --next ${parts[@]+"${parts[@]}"} \
            || die "No good backup, so no upgrade. No component was replaced. If AXIAM does not answer: ./run.sh up"
        vm_data stack-apply ${parts[@]+"${parts[@]}"} \
            || die "No component was replaced. ./run.sh up starts AXIAM again."
        { "$HERE/run.sh" up && "$HERE/run.sh" install --only verify; } \
            || die "The new components did not come up cleanly. Read the messages above, then UPGRADE-STACK.md, \"Going back\"."
        ok "Done. Now UPGRADE-STACK.md, step 3: the checks only you can do."
        ;;
    rollback-stack)
        need_install_env
        rc=0; vm_data stack-undo "$@" || rc=$?
        (( rc != 3 )) || exit 0
        (( rc == 0 )) || die "The way back did not finish. Read the messages above before you start anything."
        { "$HERE/run.sh" up && "$HERE/run.sh" install --only verify; } || die "The earlier stack did not come up cleanly: read the messages above."
        ok "The earlier components run again."
        ;;
    rollback)
        need_install_env
        if [[ "${1:-}" == --keep-data ]]; then
            ver="${2:-}"; ver="${ver#v}"; archive=""
            [[ "$ver" =~ $VERSION_RE ]] || die "usage: ./run.sh rollback --keep-data <version>"
        else
            archive="${1:-}"
            [[ -s "$archive" ]] || die "usage: ./run.sh rollback <archive> | --keep-data <version>
      Archives: $BACKUP_DIR"
            ver="$(archive_version "$archive")"
        fi
        cur="$(install_env AXIAM_IMAGE_TAG)"
        if [[ -n "$archive" ]]; then
            say "Back to $ver WITH the database of the backup. What was written since is lost (UPGRADE.md, \"Going back\")."
        else
            say "Back to $ver on the PRESENT database. Nothing is lost, if PASSWORD_HASH_1_7_COMPAT was \"true\" since the first start of $cur (UPGRADE.md, \"Going back\"). It is now: $(value_or_none PASSWORD_HASH_1_7_COMPAT)"
        fi
        confirm "rollback" "Type rollback to go on: "
        set_version "$ver"
        "$HERE/run.sh" install --from checkout --until edge \
            || { set_version "$cur"; die "The preparation failed. Nothing was replaced; host/install.env names $cur again."; }
        if [[ -n "$archive" ]]; then
            send_archive "$archive"
            "$HERE/run.sh" data restore "axiam-tech-backups/$(basename "$archive")" \
                || { set_version "$cur"; die "The restore did not finish; host/install.env names $cur again. Read the messages above before you start anything."; }
        fi
        "$HERE/run.sh" install --from config || die "$ver did not come up cleanly: read the messages above."
        ok "The VM runs $ver again."
        ;;
    rebuild)
        need_install_env
        archive="${1:-}"
        [[ -s "$archive" ]] || die "usage: ./run.sh rebuild <archive>      (a NEW, empty VM; runbook §13.3)"
        ver="$(archive_version "$archive")"
        say "Building AXIAM $ver on a new VM, with the data of $(basename "$archive")"
        confirm "rebuild" "Type rebuild to go on: "
        set_version "$ver"
        "$HERE/run.sh" install --until config
        send_archive "$archive"
        "$HERE/run.sh" data rebuild "axiam-tech-backups/$(basename "$archive")"
        "$HERE/run.sh" install --from stack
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
