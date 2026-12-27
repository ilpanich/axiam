#!/usr/bin/env bash
# Back up the three things that cannot be rebuilt.
#
#   1. The VAULT RAFT SNAPSHOT. Losing Vault loses `opaque_setup_key`, which
#      means a password reset for every user in every tenant. Raft snapshots are
#      consistent and can be taken while Vault runs — one of the reasons these
#      manifests do not use the `file` backend.
#   2. The SURREALDB DATA. Every user, role, resource, certificate and audit
#      record.
#   3. The OPENTOFU STATE. It holds the datastore password, the broker password
#      and the server's Vault token. It is a secret; see D5 in
#      claude_dev/rpi5-k3s-opentofu-plan.md and §6 of the operator guide.
#
# WHAT THIS DOES NOT BACK UP, ON PURPOSE: your unseal shares. They are not on
# this machine, which is the point of the ceremony. A backup of the sealed data
# plus the shares in the same place is not a backup, it is a copy of the keys.
#
# A BACKUP THAT MISSES A PART FAILS. If the datastore export fails or is cut off,
# or a Vault snapshot was asked for (VAULT_TOKEN is set) and was not taken, the
# parts that did succeed are still written, to an archive whose name ends in
# `.INCOMPLETE.tar.gz`, and the script exits non-zero.
#
# THE ARCHIVE IS A SECRET. It is written mode 0600 into a directory this script
# creates mode 0700. Copy it OFF THE PI — a backup on the disk you are backing
# up survives exactly the failures you were not worried about.
#
# Usage:
#   ./04-backup.sh                          # -> ~/axiam-backups/axiam-<date>.tar.gz
#   ./04-backup.sh --out /mnt/usb           # somewhere else
#   ./04-backup.sh --rsync user@host:path/  # and push it off the device
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=_lib.sh
source "$HERE/_lib.sh"

NS="${AXIAM_NAMESPACE:-axiam}"
OUT_DIR="${HOME}/axiam-backups"
STATE_DIR="${AXIAM_TOFU_STATE_DIR:-${HOME}/axiam-infra/state}"
RSYNC_TARGET=""

while (( $# )); do
    case "$1" in
        --out) OUT_DIR="${2:?--out needs a directory}"; shift 2 ;;
        --rsync) RSYNC_TARGET="${2:?--rsync needs a target}"; shift 2 ;;
        -h | --help) sed -n '2,30p' "${BASH_SOURCE[0]}"; exit 0 ;;
        *) die "Unknown argument: $1" ;;
    esac
done

need kubectl
STAMP="$(date +%F-%H%M)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
umask 077
FAILED=()  # parts this run should have produced and did not
mkdir -p "$OUT_DIR"; chmod 700 "$OUT_DIR"

# ---------------------------------------------------------------------------
# 1. Vault Raft snapshot
# ---------------------------------------------------------------------------
# Needs a token with `read` on `sys/storage/raft/snapshot`, which the `axiam`
# policy deliberately does NOT grant — the server's token is read-only on one
# path. Issue a short-lived one for this, or use the root token if you have not
# revoked it yet (you should have).
if [[ -n "${VAULT_TOKEN:-}" ]]; then
    say "Taking a Vault Raft snapshot"
    # The token goes in on stdin: as an argument of `kubectl exec` it would be in
    # the process list, here and on the node, for as long as the command runs.
    # shellcheck disable=SC2016  # $VAULT_TOKEN expands in the pod, not here
    if printf '%s\n' "$VAULT_TOKEN" | kubectl -n "$NS" exec -i vault-0 -- sh -c '
            read -r VAULT_TOKEN
            export VAULT_TOKEN VAULT_ADDR=https://127.0.0.1:8200 VAULT_CACERT=/vault/tls/ca.crt
            exec vault operator raft snapshot save /tmp/vault.snap' >/dev/null \
        && kubectl -n "$NS" cp "${NS}/vault-0:/tmp/vault.snap" "$WORK/vault.snap" >/dev/null \
        && gzip -t "$WORK/vault.snap"  # a Raft snapshot is a gzipped tar
    then
        ok "Vault snapshot: $(stat -c%s "$WORK/vault.snap") bytes"
    else
        rm -f "$WORK/vault.snap"
        FAILED+=("Vault snapshot")
        warn "Snapshot failed. The commonest cause is scope: the 'axiam' policy
  grants read on one KV path and nothing on sys/. Issue a short-lived token with
  a policy that permits 'read' on 'sys/storage/raft/snapshot', use it here, and
  revoke it."
    fi
    kubectl -n "$NS" exec vault-0 -- rm -f /tmp/vault.snap >/dev/null 2>&1 || true
else
    warn "VAULT_TOKEN is not set, so no Vault snapshot was taken. This backup
  therefore does NOT protect the OPAQUE setup key, and restoring from it means a
  password reset for every user in every tenant. Take one:
      read -rs VAULT_TOKEN && export VAULT_TOKEN
      ./04-backup.sh
      unset VAULT_TOKEN"
fi

# ---------------------------------------------------------------------------
# 2. SurrealDB
# ---------------------------------------------------------------------------
# `surreal export` through the running server, rather than copying the surrealkv
# directory out from under a live process.
#
# The image holds the `surreal` binary and nothing else: no shell, no `tar` (so no
# `kubectl cp`), no `rm`. The dump therefore goes to stdout (`-`), and no file is
# written in the pod. The credentials are not passed at all: `surreal` reads
# SURREAL_USER and SURREAL_PASS, which the pod already has in its environment
# (k8s/surrealdb/statefulset.yml), so they are in no argument list.
db_exec() {
    kubectl -n "$NS" exec -i surrealdb-0 -- /surreal "$@" \
        --endpoint http://127.0.0.1:8000 --namespace axiam --database axiam
}

# The format has no end marker, and `surreal import` accepts a dump that stops
# short without a word. So: every table the database lists must be in it, and it
# must not end inside a statement. A database that does not exist exports
# "successfully" as a preamble, which the `_migration` check rejects.
check_export() {
    local dump="$1" tables table last
    [[ -s "$dump" ]] || { warn "The export is empty."; return 1; }
    grep -q '^DEFINE TABLE _migration ' "$dump" \
        || { warn "The export holds no AXIAM schema."; return 1; }
    tables="$(echo 'INFO FOR DB;' | db_exec sql --hide-welcome --log warn \
        | grep -oE 'DEFINE TABLE [^ ]+')" \
        || { warn "Could not list the tables to check the export against."; return 1; }
    while read -r table; do
        grep -qF -- "$table " "$dump" \
            || { warn "The export is cut off: '${table#DEFINE TABLE }' is missing."; return 1; }
    done <<<"$tables"
    last="$(grep -v '^[[:space:]]*$' "$dump" | tail -n 1)"
    [[ "$last" == *';' || "$last" == '-- ------------------------------' ]] \
        || { warn "The export is cut off in the middle of a statement."; return 1; }
}

say "Exporting SurrealDB"
if db_exec export --log warn - </dev/null >"$WORK/axiam.surql" \
    && check_export "$WORK/axiam.surql"
then
    ok "SurrealDB export: $(stat -c%s "$WORK/axiam.surql") bytes"
else
    rm -f "$WORK/axiam.surql"
    FAILED+=("SurrealDB export")
    warn "No usable SurrealDB export. The messages above say why."
fi

# ---------------------------------------------------------------------------
# 3. OpenTofu state
# ---------------------------------------------------------------------------
if [[ -d "$STATE_DIR" ]]; then
    say "Copying OpenTofu state from $STATE_DIR"
    mkdir -p "$WORK/tofu-state"
    cp -a "$STATE_DIR/." "$WORK/tofu-state/"
    ok "State copied. It is ENCRYPTED only if you configured the encryption
  passphrase (encryption.tofu); it holds the datastore password, the broker
  password and the server's Vault token either way."
else
    warn "No OpenTofu state at $STATE_DIR. Set AXIAM_TOFU_STATE_DIR if it lives
  elsewhere — a backup without it cannot reproduce the credentials, and those
  credentials are honoured only on the FIRST boot of an empty volume, so they
  cannot simply be re-minted."
fi

# ---------------------------------------------------------------------------
# 4. What was running, so a restore knows what to restore into
# ---------------------------------------------------------------------------
kubectl -n "$NS" get deploy,statefulset -o jsonpath='{range .items[*]}{.kind}/{.metadata.name}{"\t"}{.spec.template.spec.containers[*].image}{"\n"}{end}' \
    > "$WORK/images.txt" 2>/dev/null || true
kubectl -n "$NS" get pvc -o wide > "$WORK/pvcs.txt" 2>/dev/null || true
{
    echo "AXIAM backup taken $(date -Is)"
    echo "node: $(uname -srm)"
    echo "k3s:  $(k3s --version 2>/dev/null | head -1 || echo unknown)"
} > "$WORK/MANIFEST.txt"

# ---------------------------------------------------------------------------
# 5. One archive, 0600
# ---------------------------------------------------------------------------
ARCHIVE="${OUT_DIR}/axiam-${STAMP}.tar.gz"
if (( ${#FAILED[@]} )); then
    ARCHIVE="${ARCHIVE%.tar.gz}.INCOMPLETE.tar.gz"
    printf 'MISSING: %s\n' "${FAILED[@]}" >>"$WORK/MANIFEST.txt"
fi
tar -czf "$ARCHIVE" -C "$WORK" .
chmod 600 "$ARCHIVE"
ok "Wrote $ARCHIVE ($(du -h "$ARCHIVE" | cut -f1))"

if [[ -n "$RSYNC_TARGET" ]]; then
    need rsync
    say "Pushing to $RSYNC_TARGET"
    rsync -a --chmod=F600 "$ARCHIVE" "$RSYNC_TARGET"
    ok "Copied off the device."
else
    warn "STILL ON THE PI. A backup on the disk you are backing up protects you
  from the failures you were not worried about. Re-run with
  --rsync user@host:backups/, or copy it by hand, now rather than later."
fi

if (( ${#FAILED[@]} )); then
    die "INCOMPLETE BACKUP, missing: $(IFS=,; echo "${FAILED[*]}"). What succeeded is in $ARCHIVE"
fi
