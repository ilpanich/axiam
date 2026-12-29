#!/usr/bin/env bash
# Tests of the encryption-format switch: ./run.sh upgrade --encrypt-new-format,
# its way back, and what keeps a release before 1.9 away from new values.
#
#     bash infra/axiam-tech-vm/tests/encrypt_format_test.sh
#
# Real: run.sh, axiam-tech-data's format commands, at-rest.sh, the override
# template and install.sh's render function. Faked on PATH, so that nothing leaves
# this machine: tofu, ssh, scp, gpg, curl, docker and axiam-server. The fake VM
# is a directory; the fake ssh stands in for install.sh and for the backup.
set -euo pipefail

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT
export T
BIN="$T/bin"
mkdir -p "$BIN"

fake() { # fake <name>: an executable on PATH, its body from stdin
    { printf '#!/usr/bin/env bash\n'; cat; } > "$BIN/$1"
    chmod +x "$BIN/$1"
}

fake tofu <<'EOF'
[[ "$1" != output ]] || printf '192.0.2.1'
EOF
fake gpg <<'EOF'
echo "public key"
EOF
fake curl <<'EOF'
case "$*" in *token?scope*) echo '{"token":"t"}' ;; *) echo '{}' ;; esac
EOF
fake ssh <<'EOF'
while [[ "$1" == -* ]]; do shift; done
shift
cmd="$*"
export HOME="$T/vm"
cd "$HOME"
case "$cmd" in
    "sudo bash axiam-tech-installer/install.sh"*) exec fake-install ${cmd#*install.sh} ;;
    *"axiam-tech-data backup"*)
        echo "backup" >> "$T/log"
        echo "${cmd#*axiam-tech-data backup}" >> "$T/backup_args"
        [[ ! -f "$T/state/backup_fails" ]] || { echo "✗ Vault refused the shares." >&2; exit 1; }
        [[ "$cmd" != *--leave-stopped* ]] || echo false > "$T/state/running"
        mkdir -p axiam-tech-backups
        v="$(cat "$T/state/image")"
        printf 'version=%s\n' "$v" > MANIFEST
        cp "$T/state/values" values
        tar -C axiam-tech -czf config.tar.gz .
        tar -cf "axiam-tech-backups/axiam-$v-x.tar" ./MANIFEST ./values ./config.tar.gz ;;
    *"axiam-tech-data latest")
        f="$(ls -1t "$HOME"/axiam-tech-backups/*.tar | head -1)"
        echo "$(sha256sum "$f" | cut -d' ' -f1) $f" ;;
    *"axiam-tech-data restore"*)
        echo "restore" >> "$T/log"
        [[ ! -f "$T/state/restore_fails" ]] || { echo "✗ The database could not be kept." >&2; exit 1; }
        WORK="$(mktemp -d "$T/work.XXXXXX")" NEW_FORMAT_MARK="$HOME/axiam-tech/at-rest-new"
        tar -C "$WORK" -xf "${cmd##* }"
        eval "$(sed -n '/^format_of_archive() {/,/^}/p' "$SRC_DIR/host/axiam-tech-data")"
        format_of_archive
        cp "$WORK/values" "$T/state/values" ;;
    *"axiam-tech-data format marker") [[ ! -f "$T/state/no_answer" ]] || exit 255; exec bash -c "$cmd" ;;
    *) exec bash -c "$cmd" ;;
esac
EOF
# What install.sh does to the encryption format: its own checks and its own
# rendering of the override, then the container that compose would create.
fake fake-install <<'EOF'
set -euo pipefail
echo "install $*" >> "$T/log"
HERE="$HOME/axiam-tech-installer"
CONF_DIR="$HOME/axiam-tech"
source "$HERE/at-rest.sh"
source "$HERE/install.env"
AT_REST_FORMAT="${AT_REST_FORMAT:-$(at_rest_configured "$CONF_DIR/compose.override.yml")}"
at_rest_check "$AT_REST_FORMAT" "$AXIAM_IMAGE_TAG"
[[ "$*" == "--from config" || ! -f "$T/state/prepare_fails" ]] || { echo "✗ Cannot pull." >&2; exit 1; }
[[ "$*" == "--from config" ]] || exit 0
at_rest_guard "$CONF_DIR" "$AXIAM_IMAGE_TAG"
ISSUER_HOST=x APEX_HOST=x REDIRECT_APEX_TO=x MTLS_PORT=1 AXIAM_DIR=x DEPLOYMENT_OPERATORS=""
PASSWORD_HASH_1_7_COMPAT="" AMQP_AUTHZ_REPLY_QUEUES="" JWT_PREVIOUS_KEYS_UNTIL=""
eval "$(sed -n '/^render() {/,/^}/p' "$SRC_DIR/host/install.sh")"
render "$HERE/compose.override.yml.tmpl" "$CONF_DIR/compose.override.yml"
at_rest_mark "$CONF_DIR" "$AT_REST_FORMAT"
echo "$AXIAM_IMAGE_TAG" > "$T/state/image"
f="$(at_rest_configured "$CONF_DIR/compose.override.yml")"
echo "${f:-compat_1_8}" > "$T/state/format"
echo true > "$T/state/running"
echo "started ${f:-compat_1_8} $AXIAM_IMAGE_TAG" >> "$T/log"
if [[ -f "$T/state/unhealthy" && "${f:-compat_1_8}" == "$(cat "$T/state/unhealthy")" ]]; then
    echo "✗ axiam-server is not healthy after 3 minutes" >&2
    exit 1
fi
EOF
fake scp <<'EOF'
[[ "$1" != -q ]] || shift
dest="${!#}"
for src in "${@:1:$#-1}"; do
    if [[ "$src" == *@*:* ]]; then cp "${src#*:}" "$dest"; else cp "$src" "$T/vm/${dest#*:}"; fi
done
EOF
fake docker <<'EOF'
case "$1" in
    inspect)
        case "$*" in
            *Config.Image*) echo "ghcr.io/ilpanich/axiam/server:$(cat "$T/state/image")" ;;
            *State.Running*) cat "$T/state/running" ;;
            *Config.Env*) echo "AXIAM__AUTH__AT_REST_FORMAT=$(cat "$T/state/format")" ;;
            *Mounts*) echo db-volume ;;
        esac ;;
    run) printf '%s\t/v\n' "$(cat "$T/state/db_kb")" ;;
    exec) [[ "$(cat "$T/state/running")" == true ]] || exit 1; shift 3; exec axiam-server "$@" ;;
    *) exit 1 ;;
esac
EOF
# state/values: "<current key> <other key> <1.8 form>" rows of one table.
fake axiam-server <<'EOF'
image="$(cat "$T/state/image")"
if [[ "$image" == 1.[0-8].* ]]; then echo "OLD SERVER STARTED" >> "$T/log"; exit 0; fi
[[ "$1" == rekey ]] || exit 2
shift
op="${1:-run}"
echo "rekey $op" >> "$T/log"
format="$(cat "$T/state/format")"
read -r cur oth old < "$T/state/values"
fault=""
[[ ! -f "$T/state/fault" ]] || read -r fop fault < "$T/state/fault"
if [[ -n "$fault" && "$fop" == "$op" ]]; then rm "$T/state/fault"; else fault=""; fi
case "$op" in
    --status)
        [[ ! -f "$T/state/garbled" ]] || { echo "status: fine"; exit 0; }
        printf 'table                current  other  legacy\n'
        printf 'user                 %s  %s  %s\n' "$cur" "$oth" "$old"
        printf 'export_job           1  0  3\n'
        [[ ! -f "$T/state/unopenable" ]] || { echo "no key opens: user abc"; exit 1; } ;;
    run)
        [[ "$format" == envelope* ]] || exit 2
        case "$fault" in
            "") echo "$((cur + oth + old)) 0 0" > "$T/state/values" ;;
            skip) echo "$((cur + oth + old - 1)) 0 1" > "$T/state/values" ;;
            *) echo "$((cur + 1)) $oth $((old - 1))" > "$T/state/values"; exit "$fault" ;;
        esac ;;
    --to-legacy)
        [[ "$format" == compat_1_8 ]] || exit 2
        case "$fault" in
            "") echo "0 0 $((cur + oth + old))" > "$T/state/values" ;;
            *) echo "$((cur - 1)) $oth $((old + 1))" > "$T/state/values"; exit "$fault" ;;
        esac ;;
esac
EOF

export PATH="$BIN:$PATH" SRC_DIR="$SRC"
export AXIAM_TOFU_STATE_DIR="$T/tofu" AXIAM_TECH_BACKUP_DIR="$T/backups"
PC="$T/pc"

vm() { # vm <release>: a new fake VM on it, and a PC that matches
    rm -rf "$T/vm" "$T/state" "$T/pc" "$T/backups" "$T/log"
    mkdir -p "$T/vm/axiam-tech" "$T/state" "$PC/tofu/vm" "$PC/tofu/dns"
    cp -r "$SRC/run.sh" "$SRC/host" "$PC/"
    sed -e "s/^AXIAM_TAG=.*/AXIAM_TAG=\"v$1\"/" -e "s/^AXIAM_IMAGE_TAG=.*/AXIAM_IMAGE_TAG=\"$1\"/" \
        -e 's/^TAG_SIGNING_KEY_FPR=.*/TAG_SIGNING_KEY_FPR="0000"/' \
        -e '$a PASSWORD_HASH_1_7_COMPAT="true"' "$SRC/host/install.env.example" > "$PC/host/install.env"
    printf 'AXIAM_DIR=%q\nAXIAM_IMAGE_TAG=%q\nISSUER_HOST=x\nBOOTSTRAP_ADMIN_EMAIL=x\n' "$T/vm/axiam" "$1" > "$T/vm/axiam-tech/settings.env"
    echo "$1" > "$T/state/image"
    echo compat_1_8 > "$T/state/format"
    echo true > "$T/state/running"
    echo "0 0 5" > "$T/state/values"
    echo 100 > "$T/state/db_kb"
    : > "$T/log"
}

RC=0
run() { # run <confirmation> <run.sh args>: in a terminal, as confirm() wants one
    local answer="$1"; shift
    RC=0
    printf '%s\n' "$answer" | script -qec "bash $PC/run.sh $*" /dev/null > "$T/out" 2>&1 || RC=$?
    : > "$T/last"
    cp "$T/log" "$T/last"
    : > "$T/log"
}

FAILED=0
CASE=""
check() { # check <what> <command...>
    local what="$1"; shift
    if ! "$@" >/dev/null 2>&1; then
        printf '✗ %s: %s\n' "$CASE" "$what"
        FAILED=$((FAILED + 1))
        sed 's/^/    | /' "$T/out" | tail -15
    fi
}
says()      { grep -qF -- "$1" "$T/out"; }
logged()    { grep -qx -- "$1" "$T/last"; }
not()       { ! "$@"; }
is()        { [[ "$(cat "$1" 2>/dev/null)" == "$2" ]]; }
setting()   { grep -qx "AT_REST_FORMAT=\"$1\"" "$PC/host/install.env"; }
marked()    { [[ -f "$T/vm/axiam-tech/at-rest-new" ]]; }
# The steps that change something or look at values, in order.
steps()     { grep -E '^(backup|restore|started|rekey)' "$T/last" | tr '\n' ';'; }
steps_are() { [[ "$(steps)" == "$1" ]] || { echo "steps: $(steps)" >> "$T/out"; return 1; }; }

CASE="upgrade without the option"
vm 1.8.0
run upgrade upgrade 1.9.0
check "succeeds" test "$RC" = 0
check "keeps the 1.8 form" is "$T/state/format" compat_1_8
check "no rekey" not grep -q '^rekey' "$T/last"
check "names the option" says "--encrypt-new-format"
check "not marked" not marked

CASE="dry run"
vm 1.8.0
run "" upgrade --dry-run --encrypt-new-format 1.9.0
check "succeeds" test "$RC" = 0
check "changes nothing" steps_are ""
check "install.env untouched" not grep -q '^AT_REST_FORMAT' "$PC/host/install.env"

CASE="refusals before anything"
vm 1.8.0
run upgrade upgrade --encrypt-new-format 1.8.1
check "needs 1.9" says "needs release 1.9.0"
run upgrade upgrade --encrypt-new-format --without-backup 1.9.0
check "needs a backup" says "does not run without a backup"
check "nothing done" steps_are ""
echo 'AT_REST_FORMAT="yes"' >> "$PC/host/install.env"
run upgrade upgrade --encrypt-new-format 1.9.0
check "invalid setting" says "is not compat_1_8"
check "nothing done" steps_are ""
vm 1.8.0
echo 999999999999 > "$T/state/db_kb"
run upgrade upgrade --encrypt-new-format 1.9.0
check "no disk" says "Not enough disk"
check "nothing done" steps_are ""

CASE="backup fails"
vm 1.8.0
touch "$T/state/backup_fails"
run upgrade upgrade --encrypt-new-format 1.9.0
check "fails" test "$RC" != 0
check "no switch, no rekey" steps_are "backup;"
check "still 1.8" is "$T/state/image" 1.8.0

CASE="switch from 1.8, then again"
vm 1.8.0
run upgrade upgrade --encrypt-new-format 1.9.0
check "succeeds" test "$RC" = 0
check "order" steps_are "backup;started compat_1_8 1.9.0;rekey --status;started envelope 1.9.0;rekey run;rekey --status;"
check "install.env" setting envelope
check "marked" marked
check "values rewritten" is "$T/state/values" "5 0 0"
check "says what remains" says "envelope_only"
check "never asked a 1.8 server" not grep -q "OLD SERVER" "$T/last"
run "" upgrade --encrypt-new-format
check "second run succeeds" test "$RC" = 0
check "has nothing to do" says "Nothing to do"
check "without a backup or restart" steps_are "rekey --status;rekey --status;"

CASE="next upgrade stays"
run upgrade upgrade 1.9.1
check "succeeds" test "$RC" = 0
check "envelope" is "$T/state/format" envelope
check "no hint" not says "--encrypt-new-format switches"
sed -i '/^AT_REST_FORMAT=/d' "$PC/host/install.env"
run upgrade upgrade 1.9.2
check "envelope even if install.env lost the line" is "$T/state/format" envelope

CASE="1.8 is refused while new values are left"
run rollback rollback --keep-data 1.8.0
check "fails" test "$RC" != 0
check "says the way" says "--encrypt-old-format"
check "nothing done" steps_are ""
sed -i 's/^AXIAM_IMAGE_TAG=.*/AXIAM_IMAGE_TAG="1.8.0"/; s/^AXIAM_TAG=.*/AXIAM_TAG="v1.8.0"/' "$PC/host/install.env"
run "" install --from config
check "install refuses too" test "$RC" != 0
check "nothing started" steps_are ""

CASE="1.8 is refused while the VM cannot be asked"
touch "$T/state/no_answer"
run rollback rollback --keep-data 1.8.0
check "fails" test "$RC" != 0
check "nothing done" steps_are ""
check "stops at the question" not says "Type rollback"
rm "$T/state/no_answer"

CASE="way back, interrupted and repeated"
sed -i 's/^AXIAM_IMAGE_TAG=.*/AXIAM_IMAGE_TAG="1.9.2"/; s/^AXIAM_TAG=.*/AXIAM_TAG="v1.9.2"/' "$PC/host/install.env"
echo "--to-legacy 130" > "$T/state/fault"
run "" upgrade --encrypt-old-format --dry-run
check "dry run changes nothing" steps_are ""
run "old format" upgrade --encrypt-old-format --without-backup
check "needs a backup" says "does not run without a backup"
check "nothing done" steps_are ""
echo 999999999999 > "$T/state/db_kb"
run "old format" upgrade --encrypt-old-format
check "no disk" says "Not enough disk"
check "nothing done without disk" steps_are ""
echo 100 > "$T/state/db_kb"
touch "$T/state/backup_fails"
run "old format" upgrade --encrypt-old-format
check "no backup, no way back" test "$RC" != 0
check "nothing rewritten" steps_are "backup;"
check "setting untouched" not grep -q "^AT_REST_FORMAT=" "$PC/host/install.env"
rm "$T/state/backup_fails"
echo "--to-legacy 130" > "$T/state/fault"
run "old format" upgrade --encrypt-old-format --without-vault
check "fails" test "$RC" != 0
check "says run again" says "continues where it stopped"
check "still marked" marked
check "passes --without-vault on" grep -q -- "--without-vault" "$T/backup_args"
run "old format" upgrade --encrypt-old-format
check "succeeds" test "$RC" = 0
check "order" steps_are "rekey --status;backup;started compat_1_8 1.9.2;rekey --to-legacy;rekey --status;"
check "old form" is "$T/state/values" "0 0 5"
check "install.env" setting compat_1_8
check "mark gone" not marked
touch "$T/vm/axiam-tech/at-rest-new"
run "" upgrade --encrypt-old-format
check "nothing left succeeds" test "$RC" = 0
check "without a backup or restart" steps_are "rekey --status;rekey --status;"
check "and clears the mark" not marked
run rollback rollback --keep-data 1.8.0
check "1.8 is now allowed" test "$RC" = 0
check "runs 1.8" is "$T/state/image" 1.8.0

CASE="rollback to a 1.8 archive on a switched VM"
vm 1.8.0
run upgrade upgrade --encrypt-new-format 1.9.0
archive="$T/backups/axiam-1.8.0-x.tar"
check "switched" marked
touch "$T/state/restore_fails"
run rollback rollback "$archive"
check "a failed restore fails" test "$RC" != 0
check "version as before" grep -qx 'AXIAM_IMAGE_TAG="1.9.0"' "$PC/host/install.env"
check "format as before" setting envelope
check "nothing started" steps_are "restore;"
sed -i '/^AT_REST_FORMAT=/d' "$PC/host/install.env"
run rollback rollback "$archive"
check "unset stays unset after a failed restore" setting ""
rm "$T/state/restore_fails"
touch "$T/state/prepare_fails"
sed -i '/^AT_REST_FORMAT=/d' "$PC/host/install.env"
run rollback rollback "$archive"
check "a failed preparation fails" test "$RC" != 0
check "unset stays unset after a failed preparation" setting ""
rm "$T/state/prepare_fails"
run rollback rollback "$archive"
check "goes through" test "$RC" = 0
check "order" steps_are "restore;started compat_1_8 1.8.0;"
check "mark gone" not marked
check "old values" is "$T/state/values" "0 0 5"

CASE="health failure after the switch"
vm 1.8.0
echo envelope > "$T/state/unhealthy"
run upgrade upgrade --encrypt-new-format 1.9.0
check "fails" test "$RC" != 0
check "stops before rekey" not logged "rekey run"
check "names the way back" says "--encrypt-old-format"
check "marked, so 1.8 is refused" marked
rm "$T/state/unhealthy"
run upgrade upgrade --encrypt-new-format 1.9.0
check "second run succeeds" test "$RC" = 0
check "rewritten" is "$T/state/values" "5 0 0"

CASE="health failure of the upgrade itself"
vm 1.8.0
echo compat_1_8 > "$T/state/unhealthy"
run upgrade upgrade --encrypt-new-format 1.9.0
check "fails" test "$RC" != 0
check "never switched" not marked
check "no rekey" not grep -q "^rekey" "$T/last"

for rc in 1 2 130; do
    CASE="rekey exit $rc"
    vm 1.8.0
    echo "run $rc" > "$T/state/fault"
    run upgrade upgrade --encrypt-new-format 1.9.0
    check "fails" test "$RC" != 0
    check "stops at rekey" logged "rekey run"
    check "says run again" says "continues where it stopped"
    check "no success text" not says "no value in the old form is left"
    run upgrade upgrade --encrypt-new-format
    check "second run succeeds" test "$RC" = 0
    check "rewritten" is "$T/state/values" "5 0 0"
done

CASE="a row left behind by rekey"
vm 1.9.0
echo "run skip" > "$T/state/fault"
run upgrade upgrade --encrypt-new-format
check "fails" test "$RC" != 0
check "names it" says "Not yet in the new format: user: 1"

CASE="a value no key opens, on 1.9"
vm 1.9.0
touch "$T/state/unopenable"
run upgrade upgrade --encrypt-new-format
check "fails" test "$RC" != 0
check "before the backup and the switch" steps_are "rekey --status;"

CASE="a value no key opens, from 1.8"
vm 1.8.0
touch "$T/state/unopenable"
run upgrade upgrade --encrypt-new-format 1.9.0
check "fails" test "$RC" != 0
check "upgraded, not switched" steps_are "backup;started compat_1_8 1.9.0;rekey --status;"

CASE="unreadable status"
vm 1.9.0
touch "$T/state/garbled"
echo compat_1_8 > "$T/state/format"
run "old format" upgrade --encrypt-old-format
check "fails closed" test "$RC" != 0
check "says so" says "Cannot read the output"

CASE="status as key=value lines"
eval "$(sed -n '/^remaining() {/,/^}/p' "$SRC/host/axiam-tech-data")"
RC=0; echo "user current=2 other=0 legacy=0" | remaining new > "$T/out" 2>&1 || RC=$?
check "none left" test "$RC" = 0
RC=0; echo "user: current=2, other_key=0, legacy=1" | remaining new > "$T/out" 2>&1 || RC=$?
check "one left" test "$RC" != 0

CASE="a restored database brings its mark"
eval "$(sed -n '/^format_of_archive() {/,/^}/p' "$SRC/host/axiam-tech-data")"
WORK="$T/work" NEW_FORMAT_MARK="$T/work/mark"
mkdir -p "$WORK/conf"
: > "$WORK/conf/at-rest-new"
tar -C "$WORK/conf" -czf "$WORK/config.tar.gz" .
format_of_archive
check "set from an archive that has it" test -f "$NEW_FORMAT_MARK"
rm "$WORK/conf/at-rest-new"
tar -C "$WORK/conf" -czf "$WORK/config.tar.gz" .
format_of_archive
check "removed by an archive without it" test ! -e "$NEW_FORMAT_MARK"

(( FAILED == 0 )) || { printf '✗ %d checks failed\n' "$FAILED"; exit 1; }
echo "✓ encryption-format switch: all checks passed"
