#!/usr/bin/env bash
# Tests of the encryption-format switch: ./run.sh upgrade --encrypt-new-format,
# its way back, rollback and rebuild across it, and what keeps a release before
# 1.9 away from new values.
#
#     bash infra/axiam-tech-vm/tests/encrypt_format_test.sh
#
# Real: run.sh, install.sh with its stage `config` and its order of stages,
# at-rest.sh, axiam-tech-data with its backup, restore and rebuild.
# Faked, so that nothing leaves this machine and nothing needs root: the other
# stages of install.sh, Vault's part of the backup, and on PATH tofu, ssh, scp,
# gpg, curl, sudo, getent, chown, install, sleep, docker and axiam-server. The
# fake VM is a directory, a docker volume is a directory, and the database is one
# file with three counts.
set -euo pipefail

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
T="$(mktemp -d)"
trap 'rm -rf "${T:?}"' EXIT
export T
BIN="$T/bin"
mkdir -p "$BIN"
VALUES="$T/volumes/docker_surrealdb-data/values"
export VALUES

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
fake getent <<'EOF'
echo "tester:x:1000:1000::$T/vm:/bin/bash"
EOF
fake sudo <<'EOF'
while [[ "$1" == -* ]]; do [[ "$1" != -u ]] || shift; shift; done
exec "$@"
EOF
fake chown </dev/null
fake sleep </dev/null
# Without owners, and with /usr/local/bin inside the fake VM.
fake install <<'EOF'
args=()
while (( $# )); do
    case "$1" in
        -o|-g) shift 2 ;;
        *) args+=("${1/#\/usr\/local\/bin\//$T/vm-bin/}"); shift ;;
    esac
done
exec /usr/bin/install "${args[@]}"
EOF
fake scp <<'EOF'
[[ "$1" != -q ]] || shift
dest="${!#}"
for src in "${@:1:$#-1}"; do
    if [[ "$src" == *@*:* ]]; then cp "${src#*:}" "$dest"; else cp "$src" "$T/vm/${dest#*:}"; fi
done
EOF
fake ssh <<'EOF'
while [[ "$1" == -* ]]; do shift; done
shift
cmd="$*"
export HOME="$T/vm"
cd "$HOME"
case "$cmd" in
    "sudo bash axiam-tech-installer/install.sh"*) exec fake-install ${cmd#*install.sh} ;;
    "bash axiam-tech-installer/axiam-tech-data "*) exec fake-data ${cmd#*axiam-tech-data } ;;
    axiam-tech-up*) exec fake-up ;;
    *) exec bash -c "$cmd" ;;
esac
EOF

# The real script, with a file sourced before its first line that begins with $2.
fake with <<'EOF'
awk -v f="$3" -v p="$2" '!done && index($0, p) == 1 { print "source \"" f "\""; done = 1 }
    /^\[\[ \$EUID -eq 0 \]\]/ { next } { print } END { exit !done }' "$1" > "$1.test" \
    || { echo "the test cannot change $1" >&2; exit 1; }
EOF
fake fake-install <<'EOF'
script="$HOME/axiam-tech-installer/install.sh"
with "$script" 'FROM=""; ONLY=' "$T/stages.sh" && SUDO_USER=tester exec bash "$script.test" "$@"
EOF
cat > "$T/stages.sh" <<'EOF'
stage_preflight() {
    [[ "$FROM" != config || ! -f "$T/state/config_fails" ]] || die "DNS: not this VM."
    check_optional_settings
}
for s in base docker caddy checkout cert edge units verify; do eval "stage_$s() { :; }"; done
stage_images() { [[ ! -f "$T/state/prepare_fails" ]] || die "Cannot pull."; }
stage_stack() { [[ ! -f "$T/state/stack_fails" ]] || die "Vault is sealed."; fake-up; }
EOF
fake fake-data <<'EOF'
[[ ! -f "$T/state/no_answer" ]] || exit 255
case "$1" in
    backup) echo backup >> "$T/log"; echo "$*" >> "$T/backup_args" ;;
    restore|rebuild) echo "$1" >> "$T/log" ;;
esac
script="$HOME/axiam-tech-installer/axiam-tech-data"
with "$script" 'case "${1:-}" in' "$T/data.sh" && exec bash "$script.test" "$@"
EOF
cat > "$T/data.sh" <<'EOF'
snapshot_vault() { [[ ! -f "$T/state/backup_fails" ]] || die "Vault refused the shares."; echo snapshot > "$1"; }
check_vault() { [[ -s "$1" ]]; }
EOF
# What compose does with the files install.sh wrote. 1.8 cannot read a new value,
# and envelope_only refuses an old one.
fake fake-up <<'EOF'
source "$HOME/axiam-tech/settings.env"
format="$(sed -n 's/^ *AXIAM__AUTH__AT_REST_FORMAT: "\(.*\)".*/\1/p' "$HOME/axiam-tech/compose.override.yml")"
echo "$AXIAM_IMAGE_TAG" > "$T/state/image"
echo "$format" > "$T/state/format"
echo true > "$T/state/running"
rm -f "$T"/state/running-*  # compose starts the other containers too
echo "started ${format:-compat_1_8} $AXIAM_IMAGE_TAG" >> "$T/log"
read -r cur oth old < "$VALUES"
if [[ "$AXIAM_IMAGE_TAG" == 1.[0-8].* ]] && (( cur > 0 )); then echo "CANNOT READ $cur new values" >> "$T/log"; fi
if [[ "$format" == envelope_only ]] && (( old > 0 )); then echo "CANNOT READ $old old values" >> "$T/log"; fi
if [[ -f "$T/state/unhealthy" && "${format:-compat_1_8}" == "$(cat "$T/state/unhealthy")" ]]; then
    echo "✗ axiam-server is not healthy after 3 minutes" >&2
    exit 1
fi
EOF
fake docker <<'EOF'
last="${!#}"
running="$T/state/running"
[[ "$last" == axiam-server ]] || running="$T/state/running-$last"
case "$1" in
    inspect)
        case "$*" in
            *Config.Image*axiam-surrealdb) echo surrealdb/surrealdb:v4.0.0 ;;
            *Config.Image*) echo "ghcr.io/ilpanich/axiam/server:$(cat "$T/state/image")" ;;
            *'{{.Image}}'*) echo sha256:running ;;
            *State.Running*) cat "$running" 2>/dev/null || echo true ;;
            *Config.Env*) f="$(cat "$T/state/format")"; [[ -z "$f" ]] || echo "AXIAM__AUTH__AT_REST_FORMAT=$f" ;;
            *'"/data"'*) echo docker_surrealdb-data ;;
        esac ;;
    stop)
        [[ "$last" != axiam-surrealdb || ! -f "$T/state/restore_fails" ]] || exit 1
        echo false > "$running" ;;
    start) echo true > "$running" ;;
    run)
        shift
        dir="" detached=""
        while [[ "$1" == -* ]]; do
            case "$1" in
                -v) dir="${2%%:*}"; [[ "$dir" == /* ]] || dir="$T/volumes/$dir"; shift 2 ;;
                -d) detached=1; shift ;;
                --rm|-i) shift ;;
                *) shift 2 ;;
            esac
        done
        shift
        [[ -z "$detached" ]] || exit 0
        [[ "$1" != du ]] || { printf '%s\t/v\n' "$(cat "$T/state/db_kb")"; exit 0; }
        [[ -d "$dir" ]] || exit 1
        exec "${@/#\/v/$dir}" ;;
    volume)
        case "$2" in
            ls) ls "$T/volumes" ;;
            create) mkdir -p "$T/volumes/$last" ;;
            rm) shift 2; for v in "$@"; do rm -rf "${T:?}/volumes/${v:?}"; done ;;
            inspect) test -d "$T/volumes/$last" ;;
        esac ;;
    exec)
        shift
        [[ "$1" != -i ]] || shift
        name="$1" program="$2"
        shift 2
        # The throwaway container has a volume of its own name.
        [[ "$name" != *-check-* ]] || VALUES="$T/volumes/$name/values"
        case "$name $program" in
            "axiam-server /usr/local/bin/axiam-server")
                [[ "$(cat "$T/state/running")" == true ]] || exit 1
                exec axiam-server "$@" ;;
            *" /surreal")
                case "$1" in
                    export) echo "-- TABLE DATA: user" ;;
                    sql)
                        read -r query
                        case "$query" in
                            *_migration*) echo '[[145]]' ;;
                            "INFO FOR DB") echo '[{"tables":{"user":""}}]' ;;
                            *) read -r cur oth old < "$VALUES"; echo "[[$((cur + oth + old))]]" ;;
                        esac ;;
                esac ;;
            *) echo "no such container or file: $name $program" >&2; exit 126 ;;
        esac ;;
    rm|logs) ;;
    *) exit 1 ;;
esac
EOF
# $VALUES: "<current key> <other key> <1.8 form>" rows of one table.
fake axiam-server <<'EOF'
image="$(cat "$T/state/image")"
if [[ "$image" == 1.[0-8].* ]]; then echo "OLD SERVER STARTED" >> "$T/log"; exit 0; fi
[[ "$1" == rekey ]] || exit 2
shift
op="${1:-run}"
echo "rekey $op" >> "$T/log"
format="$(cat "$T/state/format")"
read -r cur oth old < "$VALUES"
# fault: "<operation> <exit code> [times]"
fault=""
if [[ -f "$T/state/fault" ]]; then
    read -r fop fault times < "$T/state/fault"
    if [[ "$fop" != "$op" ]]; then fault=""
    elif (( ${times:-1} > 1 )); then echo "$fop $fault $((times - 1))" > "$T/state/fault"
    else rm "$T/state/fault"; fi
fi
unopenable=0
[[ ! -f "$T/state/unopenable" ]] || unopenable=1
case "$op" in
    --status)
        [[ ! -f "$T/state/garbled" ]] || { echo "status: fine"; exit 0; }
        printf 'table                  current     other    legacy\n'
        printf 'user                 %9s %9s %9s\n' "$cur" "$((oth + unopenable))" "$old"
        printf 'export_job           1  0  3\n' ;;
    run)
        [[ "$format" == envelope* ]] || exit 2
        if [[ "$format" == envelope_only ]] && (( old > 0 )); then
            echo "not changed: user abc: a value in the 1.8 form" >&2
            exit 1
        fi
        if [[ -n "$fault" ]]; then echo "$((cur + oth + old - 1)) 0 1" > "$VALUES"; exit "$fault"; fi
        echo "$((cur + oth + old)) 0 0" > "$VALUES" ;;
    --to-legacy)
        [[ "$format" == compat_1_8 ]] || exit 2
        if [[ -n "$fault" ]]; then echo "1 0 $((cur + oth + old - 1))" > "$VALUES"; exit "$fault"; fi
        echo "0 0 $((cur + oth + old))" > "$VALUES" ;;
    *) exit 2 ;;
esac
(( ! unopenable )) || { echo "failed: user abc: mfa_secret: no configured key opens it" >&2; exit 1; }
EOF

export PATH="$BIN:$PATH"
export AXIAM_TOFU_STATE_DIR="$T/tofu" AXIAM_TECH_BACKUP_DIR="$T/backups"
PC="$T/pc"

vm() { # vm <release>: a new fake VM on it, and a PC that matches
    rm -rf "${T:?}"/{vm,vm-bin,state,volumes,pc,backups,log}
    mkdir -p "$T/vm/axiam-tech" "$T/vm-bin" "$T/state" "$PC/tofu/vm" "$PC/tofu/dns"
    mkdir -p "$T/vm/axiam/docker/.secrets/server-tls" "$(dirname "$VALUES")"
    cp "$SRC/../../docker/docker-compose.prod.yml" "$T/vm/axiam/docker/"
    printf 'AXIAM__DB__USERNAME=u\nAXIAM__DB__PASSWORD=p\n' > "$T/vm/axiam/docker/.secrets/stack-credentials.env"
    echo ca > "$T/vm/axiam/docker/.secrets/server-tls/client-ca.pem"
    cp -r "$SRC/run.sh" "$SRC/host" "$PC/"
    sed -e "s/^AXIAM_TAG=.*/AXIAM_TAG=\"v$1\"/" -e "s/^AXIAM_IMAGE_TAG=.*/AXIAM_IMAGE_TAG=\"$1\"/" \
        -e 's/^TAG_SIGNING_KEY_FPR=.*/TAG_SIGNING_KEY_FPR="0000"/' \
        -e '$a PASSWORD_HASH_1_7_COMPAT="true"' "$SRC/host/install.env.example" > "$PC/host/install.env"
    printf 'AXIAM_DIR=%q\nAXIAM_IMAGE_TAG=%q\nISSUER_HOST=id.axiam.tech\nBOOTSTRAP_ADMIN_EMAIL=x\n' "$T/vm/axiam" "$1" > "$T/vm/axiam-tech/settings.env"
    echo "services:" > "$T/vm/axiam-tech/compose.override.yml"
    echo "$1" > "$T/state/image"
    echo > "$T/state/format"
    echo true > "$T/state/running"
    echo "0 0 5" > "$VALUES"
    echo 100 > "$T/state/db_kb"
    : > "$T/log"
}
lose_vm() { # what `tofu apply` gives after the old VM is gone
    rm -rf "${T:?}"/vm/{axiam-tech,axiam-tech-backups} "${T:?}/volumes" "${T:?}"/state/{image,format}
    mkdir "$T/volumes"
    echo false > "$T/state/running"
}

RC=0
run() { # run <typed lines> <run.sh args>: in a terminal, as confirm() wants one
    local answer="$1"; shift
    RC=0
    printf '%s\n' "$answer" | script -qec "bash $PC/run.sh $*" /dev/null > "$T/out" 2>&1 || RC=$?
    cp "$T/log" "$T/last"
    : > "$T/log"
    check "$*: no server starts on values it cannot read" not grep "CANNOT READ" "$T/last"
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
says()      { [[ "$(tr -s ' \r\n' ' ' < "$T/out")" == *"$1"* ]]; }
logged()    { grep -qx -- "$1" "$T/last"; }
not()       { ! "$@"; }
is()        { [[ "$(cat "$1" 2>/dev/null)" == "$2" ]]; }
values()    { is "$VALUES" "$1"; }
runs()      { [[ "$(cat "$T/state/format")" == "$1" || ( "$1" == compat_1_8 && -z "$(cat "$T/state/format")" ) ]]; }
setting()   { grep -qx "AT_REST_FORMAT=\"$1\"" "$PC/host/install.env"; }
unset_env() { sed -i "/^$1=/d" "$PC/host/install.env"; }
set_env()   { unset_env "$1"; echo "$1=\"$2\"" >> "$PC/host/install.env"; }
names()     { set_env AXIAM_TAG "v$1"; set_env AXIAM_IMAGE_TAG "$1"; }
# May this VM hold new values? As run.sh asks it.
marked()    { [[ "$(HOME="$T/vm" bash "$PC/host/axiam-tech-data" format marker)" == new ]]; }
archive()   { local a=("$T/backups/axiam-$1-"*.tar); printf '%s' "${a[0]}"; }
# A user signs in with a passkey: the server writes that row again, in its form.
sign_in() {
    local cur oth old
    read -r cur oth old < "$VALUES"
    if [[ "$(cat "$T/state/format")" == envelope* ]]; then
        (( old == 0 )) || echo "$((cur + 1)) $oth $((old - 1))" > "$VALUES"
    else
        (( cur == 0 )) || echo "$((cur - 1)) $oth $((old + 1))" > "$VALUES"
    fi
}
# The steps that change something or look at values, in order.
steps()     { grep -E '^(backup|restore|rebuild|started|rekey)' "$T/last" | tr '\n' ';'; }
steps_are() { [[ "$(steps)" == "$1" ]] || { echo "steps: $(steps)" >> "$T/out"; return 1; }; }

CASE="upgrade without the option"
vm 1.8.0
run upgrade upgrade 1.9.0
check "succeeds" test "$RC" = 0
check "keeps the 1.8 form" runs compat_1_8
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
check "values rewritten" values "5 0 0"
check "says what remains" says "envelope_only"
check "never asked a 1.8 server" not grep -q "OLD SERVER" "$T/last"
run "" upgrade --encrypt-new-format
check "second run succeeds" test "$RC" = 0
check "has nothing to do" says "Nothing to do"
check "without a backup or restart" steps_are "rekey --status;rekey --status;"

CASE="next upgrade stays"
run upgrade upgrade 1.9.1
check "succeeds" test "$RC" = 0
check "envelope" runs envelope
check "no hint" not says "--encrypt-new-format switches"
unset_env AT_REST_FORMAT
run upgrade upgrade 1.9.2
check "envelope even if install.env lost the line" runs envelope

CASE="1.8 is refused while new values are left"
run rollback rollback --keep-data 1.8.0
check "fails" test "$RC" != 0
check "says the way" says "--encrypt-old-format"
check "nothing done" steps_are ""
names 1.8.0
set_env AT_REST_FORMAT compat_1_8
run "" install --from config
check "install refuses too" test "$RC" != 0
check "and says why" says "Stored values may be in the new encryption format"
check "nothing started" steps_are ""

CASE="1.8 is refused while the VM cannot be asked"
touch "$T/state/no_answer"
run rollback rollback --keep-data 1.8.0
check "fails" test "$RC" != 0
check "nothing done" steps_are ""
check "stops at the question" not says "Type rollback"
rm "$T/state/no_answer"

CASE="way back, interrupted and repeated"
names 1.9.2
unset_env AT_REST_FORMAT
echo "--to-legacy 130" > "$T/state/fault"
run "" upgrade --encrypt-old-format --dry-run
check "dry run changes nothing" steps_are ""
run "old format" upgrade --encrypt-old-format --without-backup
check "needs a backup" says "does not run without a backup"
check "nothing done" steps_are ""
echo 999999999999 > "$T/state/db_kb"
run "old format" upgrade --encrypt-old-format
check "no disk" says "Not enough disk"
check "only looks without disk" steps_are "rekey --status;"
echo 100 > "$T/state/db_kb"
touch "$T/state/backup_fails"
run "old format" upgrade --encrypt-old-format
check "no backup, no way back" test "$RC" != 0
check "nothing rewritten" steps_are "rekey --status;backup;"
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
check "order" steps_are "rekey --status;rekey --status;backup;started compat_1_8 1.9.2;rekey --to-legacy;rekey --status;"
check "old form" values "0 0 5"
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

confirm=$'rollback\nid.axiam.tech'   # the second line confirms the restore
CASE="rollback to a 1.8 archive on a switched VM"
vm 1.8.0
run upgrade upgrade --encrypt-new-format 1.9.0
archive="$(archive 1.8.0)"
check "switched" marked
touch "$T/state/restore_fails"
run "$confirm" rollback "$archive"
check "a failed restore fails" test "$RC" != 0
check "version as before" grep -qx 'AXIAM_IMAGE_TAG="1.9.0"' "$PC/host/install.env"
check "format as before" setting envelope
check "nothing started" steps_are "restore;"
unset_env AT_REST_FORMAT
run "$confirm" rollback "$archive"
check "unset stays unset after a failed restore" setting ""
rm "$T/state/restore_fails"
touch "$T/state/prepare_fails"
unset_env AT_REST_FORMAT
run "$confirm" rollback "$archive"
check "a failed preparation fails" test "$RC" != 0
check "unset stays unset after a failed preparation" setting ""
rm "$T/state/prepare_fails"
run "$confirm" rollback "$archive"
check "goes through" test "$RC" = 0
check "order" steps_are "restore;started compat_1_8 1.8.0;"
check "mark gone" not marked
check "old values" values "0 0 5"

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
check "rewritten" values "5 0 0"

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
    check "rewritten" values "5 0 0"
done

CASE="rows that changed while rekey ran"
vm 1.9.0
echo "run 3" > "$T/state/fault"
run upgrade upgrade --encrypt-new-format
check "succeeds in one go" test "$RC" = 0
check "repeats rekey, nothing else" steps_are "rekey --status;backup;started compat_1_8 1.9.0;rekey --status;started envelope 1.9.0;rekey run;rekey run;rekey --status;"
echo "--to-legacy 3 2" > "$T/state/fault"
run "old format" upgrade --encrypt-old-format
check "the way back too" test "$RC" = 0
check "old form" values "0 0 5"
vm 1.9.0
echo "run 3 9" > "$T/state/fault"
run upgrade upgrade --encrypt-new-format
check "gives up" test "$RC" != 0
check "after three runs" test "$(grep -c "^rekey run" "$T/last")" = 3
check "says run again" says "continues where it stopped"

CASE="a value no key opens, on 1.9"
vm 1.9.0
touch "$T/state/unopenable"
run upgrade upgrade --encrypt-new-format
check "fails" test "$RC" != 0
check "before the backup and the switch" steps_are "rekey --status;"
check "names the cause" says "values are listed above"
check "and the way on" says "Rows that rekey cannot rewrite"
set_env AT_REST_FORMAT envelope
run "" install --from config
sign_in
run "old format" upgrade --encrypt-old-format
check "the way back stops too" test "$RC" != 0
check "before the shares and the outage" steps_are "rekey --status;"
check "with the way on" says "Rows that rekey cannot rewrite"

CASE="a value no key opens, from 1.8"
vm 1.8.0
touch "$T/state/unopenable"
run upgrade upgrade --encrypt-new-format 1.9.0
check "fails" test "$RC" != 0
check "upgraded, not switched" steps_are "backup;started compat_1_8 1.9.0;rekey --status;"

CASE="unreadable status"
vm 1.9.0
touch "$T/state/garbled"
run "old format" upgrade --encrypt-old-format
check "fails closed" test "$RC" != 0
check "says so" says "Cannot read the output"

CASE="status as key=value lines"
eval "$(sed -n '/^remaining() {/,/^}/p' "$SRC/host/axiam-tech-data")"
RC=0; echo "user current=2 other=0 legacy=0" | remaining new > "$T/out" 2>&1 || RC=$?
check "none left" test "$RC" = 0
RC=0; echo "user: current=2, other_key=0, legacy=1" | remaining new > "$T/out" 2>&1 || RC=$?
check "one left" test "$RC" != 0

CASE="install.sh checks the setting itself"
vm 1.9.0
set_env AT_REST_FORMAT "yes"
run "" install --from config
check "refuses a wrong value" says "is not compat_1_8"
names 1.8.0
set_env AT_REST_FORMAT envelope
run "" install --from config
check "refuses envelope for 1.8" says "needs release 1.9.0"
check "nothing started" steps_are ""
check "nothing configured" not grep -q AT_REST_FORMAT "$T/vm/axiam-tech/compose.override.yml"

CASE="a new VM on 1.10 writes down the form its server picks"
vm 1.10.0
lose_vm
mkdir -p "$T/vm/axiam-tech"
printf 'AXIAM_DIR=%q\nAXIAM_IMAGE_TAG=1.10.0\n' "$T/vm/axiam" > "$T/vm/axiam-tech/settings.env"
run "" install --from config
check "goes through" test "$RC" = 0
check "envelope_only is configured" grep -q 'AT_REST_FORMAT: "envelope_only"' "$T/vm/axiam-tech/compose.override.yml"
check "marked, so 1.8 is refused later" marked

CASE="an existing VM on 1.10 keeps the 1.8 form"
vm 1.10.0
run "" install --from config
check "goes through" test "$RC" = 0
check "nothing configured" not grep -q AT_REST_FORMAT "$T/vm/axiam-tech/compose.override.yml"
check "not marked" not marked

CASE="rollback to an archive with new values"
vm 1.8.0
run upgrade upgrade --encrypt-new-format 1.9.0
run "" backup
run "old format" upgrade --encrypt-old-format
run "rollback" rollback --keep-data 1.8.0
check "on 1.8, with no new value" not marked
run "$confirm" rollback "$(archive 1.9.0)"
check "goes through" test "$RC" = 0
check "new values are back" values "5 0 0"
check "marked" marked
run "rollback" rollback --keep-data 1.8.0
check "so 1.8 is refused" test "$RC" != 0

CASE="rebuild"
share=$'rebuild\none\ntwo\nthree'
vm 1.8.0
run upgrade upgrade --encrypt-new-format 1.9.0
run "" backup
lose_vm
run "$share" rebuild "$(archive 1.9.0)"
check "goes through" test "$RC" = 0
check "order" steps_are "rebuild;started envelope 1.9.0;"
check "new values" values "5 0 0"
check "marked" marked
lose_vm
run "$share" rebuild "$(archive 1.8.0)"
check "the archive of 1.8 goes through" test "$RC" = 0
check "in the 1.8 form" steps_are "rebuild;started compat_1_8 1.8.0;"
check "with its values" values "0 0 5"
check "not marked" not marked

# On 1.9, switched, with the archive that the switch made: all old values.
switched_with_envelope_only() {
    vm 1.9.0
    run upgrade upgrade --encrypt-new-format
    set_env AT_REST_FORMAT envelope_only
    run "" install --from config
    check "envelope_only is allowed once nothing old is left" runs envelope_only
}

CASE="rollback to a 1.9 archive from before the switch"
switched_with_envelope_only
run "$confirm" rollback "$(archive 1.9.0)"
check "goes through" test "$RC" = 0
check "in envelope, which reads the old values" steps_are "restore;started envelope 1.9.0;"
check "install.env" setting envelope
check "asks for the switch" says "./run.sh upgrade --encrypt-new-format"
run upgrade upgrade --encrypt-new-format
check "which works" values "5 0 0"

CASE="the same, with install.env silent"
switched_with_envelope_only
unset_env AT_REST_FORMAT
run "$confirm" rollback "$(archive 1.9.0)"
check "goes through" test "$RC" = 0
check "in a format that reads the old values" not runs envelope_only

CASE="rebuild from a 1.9 archive from before the switch"
switched_with_envelope_only
lose_vm
run "$share" rebuild "$(archive 1.9.0)"
check "goes through" test "$RC" = 0
check "in envelope" steps_are "rebuild;started envelope 1.9.0;"
check "asks for the switch" says "./run.sh upgrade --encrypt-new-format"
sign_in
run "rollback" rollback --keep-data 1.8.0
check "1.8 is refused" test "$RC" != 0
names 1.8.0
set_env AT_REST_FORMAT compat_1_8
run "" install --from config
check "by install too" test "$RC" != 0

CASE="envelope_only is refused while old values are left"
vm 1.9.0
set_env AT_REST_FORMAT envelope
run "" install --from config
set_env AT_REST_FORMAT envelope_only
run "" install --from config
check "refused" test "$RC" != 0
check "nothing restarted" steps_are "rekey --status;"
check "says the way on" says "./run.sh upgrade --encrypt-new-format"
echo false > "$T/state/running"
run "" install --from config
check "refused on a stopped server" test "$RC" != 0
check "which says how to start it" says "./run.sh up, then try again"
run "" up
check "and that starts as before" steps_are "started envelope 1.9.0;"
run upgrade upgrade 1.9.1
check "an upgrade refuses it before anything" steps_are ""
check "and says why" says "envelope_only"
run upgrade upgrade --encrypt-new-format
check "the switch goes by envelope" test "$RC" = 0
check "and rewrites" values "5 0 0"
set_env AT_REST_FORMAT envelope_only
run "" install --from config
check "then it is allowed" runs envelope_only
echo false > "$T/state/running"
run "" install --from config
check "and not asked again, so a stopped server starts" test "$RC" = 0

CASE="leftovers under envelope_only"
echo "4 0 1" > "$VALUES"
run upgrade upgrade --encrypt-new-format
check "succeeds" test "$RC" = 0
check "by envelope" runs envelope
check "nothing old is left" values "5 0 0"
check "says how to return" says 'AT_REST_FORMAT="envelope_only"'

CASE="envelope_only on a first installation"
vm 1.9.0
lose_vm
set_env AT_REST_FORMAT envelope_only
run "" install
check "is not blocked" test "$RC" = 0
check "starts" logged "started envelope_only 1.9.0"

CASE="a rebuild forgets nothing the server will write"
vm 1.9.0
run upgrade upgrade --encrypt-new-format
lose_vm
run "$share" rebuild "$(archive 1.9.0)"
check "envelope" runs envelope
check "marked before the first new value" marked

CASE="restore done, then the connection is lost"
vm 1.8.0
run upgrade upgrade --encrypt-new-format 1.9.0
touch "$T/state/config_fails"
run "$confirm" rollback "$(archive 1.8.0)"
check "fails" test "$RC" != 0
check "restored" values "0 0 5"
rm "$T/state/config_fails"
run "" up
sign_in
run "rollback" rollback --keep-data 1.8.0
check "1.8 never gets a new value" values "0 0 5"

CASE="connection lost between the settings and the start"
vm 1.9.0
touch "$T/state/stack_fails"
set_env AT_REST_FORMAT envelope
run "" install --from config
check "marked before the server can write" test -f "$T/vm/axiam-tech/at-rest-new"
rm "$T/state/stack_fails"
run "old format" upgrade --encrypt-old-format
check "the way back" test "$RC" = 0
run "" up
sign_in
check "ends in the old form" values "0 0 5"
check "for a restart too" not marked

CASE="the setting alone counts too"
vm 1.9.0
set_env AT_REST_FORMAT envelope
run "" install --from config
rm "$T/vm/axiam-tech/at-rest-new"
check "new without the mark" marked
run "rollback" rollback --keep-data 1.8.0
check "1.8 is refused" test "$RC" != 0
names 1.8.0
set_env AT_REST_FORMAT compat_1_8
run "" install --from config
check "by install too" test "$RC" != 0

CASE="undecided between the two formats"
vm 1.9.0
run upgrade upgrade --encrypt-new-format
touch "$T/state/config_fails"
run "old format" upgrade --encrypt-old-format
check "the way back fails" test "$RC" != 0
rm "$T/state/config_fails"
run "" up
run "" upgrade --encrypt-new-format
check "staying takes one command" says "Nothing to do"
check "install.env stays on the new format" setting envelope
run upgrade upgrade 1.9.1
check "and so does the next upgrade" runs envelope
run upgrade upgrade 1.9.2
check "without a hint" not says "between the two formats"
set_env AT_REST_FORMAT compat_1_8
run upgrade upgrade 1.9.3
check "a VM set to the old form with new values says so" says "between the two formats"

# What `upgrade-stack surrealdb` leaves on the VM: the volume, and the versions then.
stack_copy() {
    local dir="$T/vm/axiam-tech-backups/stack-20260101T000000Z"
    mkdir -p "$dir"
    tar -C "$T/volumes/docker_surrealdb-data" -czf "$dir/surrealdb.tar.gz" .
    printf 'SURREALDB_IMAGE="surrealdb/surrealdb:v4.0.0"\nAXIAM_VERSION="1.9.0"\n' > "$dir/previous.env"
    ! marked || touch "$dir/at-rest-new"
}

CASE="rollback-stack to a database from before the switch"
vm 1.9.0
stack_copy
run upgrade upgrade --encrypt-new-format
set_env AT_REST_FORMAT envelope_only
run "" install --from config
run "id.axiam.tech" rollback-stack surrealdb
check "goes through" test "$RC" = 0
check "the old values are back" values "0 0 5"
check "in envelope, which reads them" steps_are "started envelope 1.9.0;"
check "says the way on" says "./run.sh upgrade --encrypt-new-format"
run upgrade upgrade --encrypt-new-format
check "which works" values "5 0 0"

CASE="rollback-stack to a database with new values"
vm 1.9.0
run upgrade upgrade --encrypt-new-format
stack_copy
run "old format" upgrade --encrypt-old-format
check "no new value is left" not marked
run "id.axiam.tech" rollback-stack surrealdb
check "the new values are back" values "5 0 0"
check "marked" marked
run "rollback" rollback --keep-data 1.8.0
check "so 1.8 is refused" test "$RC" != 0

CASE="an archive whose settings cannot be read"
vm 1.9.0
run "" backup
mkdir "$T/repack"
tar -C "$T/repack" -xf "$(archive 1.9.0)"
echo damaged > "$T/repack/config.tar.gz"
(cd "$T/repack" && rm SHA256SUMS && sha256sum -- * > SHA256SUMS && tar -cf "$T/backups/unreadable.tar" .)
run "$confirm" rollback "$T/backups/unreadable.tar"
check "is refused" says "its settings cannot be read"
check "before anything is replaced" steps_are "restore;"

CASE="replaced data does not pile up"
vm 1.9.0
run "" backup
mkdir -p "$T/vm/axiam-tech-backups"
for stamp in 20200101T000000Z 20200102T000000Z 20200103T000000Z; do
    : > "$T/vm/axiam-tech-backups/replaced-$stamp-database.tar.gz"
    : > "$T/vm/axiam-tech-backups/replaced-$stamp-audit-dlq.tar.gz"
done
run "$confirm" rollback "$(archive 1.9.0)"
kept="$(cd "$T/vm/axiam-tech-backups" && printf '%s\n' replaced-*.tar.gz | sed 's/Z-.*/Z/' | sort -u)"
check "succeeds" test "$RC" = 0
check "two sets are kept" test "$(wc -l <<<"$kept")" = 2
check "the newest earlier one among them" grep -qx replaced-20200103T000000Z <<<"$kept"

(( FAILED == 0 )) || { printf '✗ %d checks failed\n' "$FAILED"; exit 1; }
echo "✓ encryption-format switch: all checks passed"
