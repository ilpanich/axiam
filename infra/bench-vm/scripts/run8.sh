#!/usr/bin/env bash
# shellcheck disable=SC2030,SC2031  # pass bodies run in subshells on purpose: caps, images and results dir must not leak between passes
# run8.sh — benchmark run 8: the follow-up passes run 7 asked for, on the SAME
# running VM (no snapshot, no reboot), so every figure compares with run 7's on
# the same hardware. Start it in tmux and leave it:
#
#     tmux new -s bench
#     ~/bench-vm/scripts/run8.sh
#
# Only what run 7 left open (claude_dev/bench-vm-runbook.md §16):
#
#   setup       run 7's results moved aside (kept, untouched), harness at
#               origin/main (03), verify (04), qualify (05) — the sysbench
#               figure must match run 7's 71,331 events/s
#   preflight   certificates, run 7's pinned images, SurrealDB 4.0.2 pulled by
#               tag and its digest recorded, provenance, the steal log
#   control     a same-day control on SurrealDB 4.0.1, AXIAM shipped caches:
#               login, userinfo, token refresh, refresh grant at 2/2, login at 4/4
#                                   -> results/run8/control-4.0.1-caps-{2x2,4x4}
#   rl          token issuance and introspection with the harness's rate limit
#               raised to 100,000,000/min: p0/p2/p3 at 2/2, p0 at 4/4, p0 on
#               the WebSocket engine — run 7 recorded only lower bounds
#                                   -> results/run8/axiam-rl-raised-*
#   kc-argon2   Keycloak password login with AXIAM's Argon2id parameters
#               (m=19456 KiB, t=2, p=1) and, beside it, with its shipped ones
#               (m=7168, t=5, p=1), 2/2 and 4/4; the seed proves the parameters
#                                   -> results/run8/keycloak-argon2-*
#   surreal402  AXIAM 1.4.0 on SurrealDB 4.0.2: CORE + refresh grant, p0,
#               shipped caches 2/2 and 4/4, caches off 2/2
#                                   -> results/run8/axiam-surreal-4.0.2-*
#   diag335     AXIAM 1.4.0 on SurrealDB 3.3.5: one login cell, with the
#               server's and the database's logs kept (logs/run8/diag335-*)
#   close       steal log off, provenance, pack, RUN-NOTES.md
#
# Restart-safe and skip-not-fatal exactly like run7.sh: a finished pass is
# recorded in ~/bench/run8/state; each pass has its own dry run and is skipped,
# with the reason recorded, if that fails. Only setup and preflight stop the run.
#
# Usage:   run8.sh | run8.sh --list | run8.sh --redo PASS
# Env:     PASSES="rl kc-argon2"  REPEAT=3  RUN8_ALLOW_NO_TMUX=1
#          BENCH_CELL_PAUSE=10 (run 7's VM default, kept for comparability)
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=_lib.sh
source "$HERE/_lib.sh"
export AXIAM_TAG="${AXIAM_TAG:-v1.4.0}"
export AXIAM_REF="${AXIAM_REF:-origin/main}"
# main has moved past v1.4.0 in crates/ and Cargo.lock since run 7 (fixes and
# dependency bumps), so no main commit is a harness-only descendant of the tag
# any more. Run 8 measures the PUBLISHED 1.4.0 image by digest, never a build
# of this checkout: accept the drift, require proto/ and the version unchanged,
# and keep the list of drifted files (runbook §16.3).
export AXIAM_ALLOW_PRODUCT_DRIFT="${AXIAM_ALLOW_PRODUCT_DRIFT:-1}"
# shellcheck source=versions.env
source "$HERE/versions.env"

AX="$BENCH_DIR/axiam"
BM="$AX/benchmarks"
ROUND="$BENCH_DIR/run8"
STATE="$ROUND/state"
LOGS="$BENCH_DIR/logs/run8"
OUT="$BM/results/run8"
REPEAT="${REPEAT:-3}"
mkdir -p "$STATE" "$LOGS"
export BENCH_CELL_PAUSE="${BENCH_CELL_PAUSE:-10}"

ALL_PASSES="setup preflight control rl kc-argon2 surreal402 diag335 close"

CORE="jwks_fetch.js oauth2_client_credentials.js oauth2_password_login.js token_introspection.js token_refresh.js userinfo.js userinfo_grpc.js authz_check_rest.js authz_check_grpc.js authz_batch_rest.js authz_batch_grpc.js oauth2_refresh_grant.js"
CONTROL="oauth2_password_login.js userinfo.js token_refresh.js oauth2_refresh_grant.js"
RL_CELLS="oauth2_client_credentials.js token_introspection.js"
LOGIN="oauth2_password_login.js"

# AXIAM's Argon2id parameters (crates/axiam-auth/src/password.rs,
# production_params: m=19456 KiB, t=2, p=1), applied to Keycloak's argon2
# provider. Keycloak 26 spells SPI options --spi-<spi>--<provider>--<option>;
# the older single-dash spelling is tried if the first does not boot.
KC_AXIAM_ARGON2="19456/2/1"
KC_SHIPPED_ARGON2="7168/5/1"   # keycloak-crypto-default 26.8.1, Argon2Parameters
KC_ARGS_NEW="--spi-password-hashing--argon2--memory=19456 --spi-password-hashing--argon2--iterations=2 --spi-password-hashing--argon2--parallelism=1"
KC_ARGS_OLD="--spi-password-hashing-argon2-memory=19456 --spi-password-hashing-argon2-iterations=2 --spi-password-hashing-argon2-parallelism=1"

SURREAL_402_TAG="surrealdb/surrealdb:v4.0.2"

# ---------------------------------------------------------------------------
# helpers (run7.sh's, with the scenario list as an argument)
# ---------------------------------------------------------------------------
ts() { date -u +%FT%TZ; }
log_main="$LOGS/run8.log"
note() { printf '[%s] %s\n' "$(ts)" "$*" | tee -a "$log_main"; }
done_mark() { printf '%s\n' "$(ts)" > "$STATE/$1.done"; rm -f "$STATE/$1.running"; note "PASS $1: done"; }
skip_mark() { printf '%s %s\n' "$(ts)" "$2" > "$STATE/$1.skipped"; rm -f "$STATE/$1.running"; note "PASS $1: SKIPPED — $2"; }
is_settled() { [[ -f "$STATE/$1.done" || -f "$STATE/$1.skipped" ]]; }
fatal() { note "FATAL: $*"; note "Fix the cause, then start run8.sh again: finished passes are kept."; exit 1; }

run_logged() {
    local name="$1"; shift
    note "  \$ $*"
    { "$@"; } 2>&1 | tee -a "$LOGS/$name.log"
    return "${PIPESTATUS[0]}"
}

load_pins() {
    # shellcheck source=run7-pins.env
    source "$HERE/run7-pins.env"
    if [[ -f "$BM/results/provenance/pinned-images.sh" ]]; then
        # shellcheck disable=SC1091
        source "$BM/results/provenance/pinned-images.sh"
    fi
    [[ -f "$ROUND/surreal-4.0.2.ref" ]] && RUN8_SURREALDB_402="$(cat "$ROUND/surreal-4.0.2.ref")"
}

steal_log_on() {
    mkdir -p "$BM/results/provenance"
    if ! pgrep -f 'vmstat -n -t 10' >/dev/null; then
        nohup vmstat -n -t 10 >> "$BM/results/provenance/vmstat-steal.txt" 2>/dev/null &
        note "steal log running (results/provenance/vmstat-steal.txt)"
    fi
}

no_caps() { unset BENCH_CPUS BENCH_MEM BENCH_DB_CPUS BENCH_DB_MEM BENCH_AUTHENTIK_WORKER_CPUS BENCH_AUTHENTIK_WORKER_MEM AXIAM__DB__ENGINE BENCH_KC_EXTRA_ARGS BENCH_KC_EXPECT_ARGON2; }

fresh_tree() {
    local dir="$1"
    if [[ -e "$dir" ]]; then
        mkdir -p "$OUT/_aborted"
        local dest
        dest="$OUT/_aborted/$(basename "$dir")-$(date -u +%Y%m%dT%H%M%SZ)"
        mv "$dir" "$dest"
        note "  moved the partial tree aside: ${dest#"$BM"/}"
    fi
    mkdir -p "$dir"
}

pack() {
    (cd "$BM" && run_logged pack just bench-pack) || note "  (bench-pack failed; the results stay on disk)"
}

# dry NAME TARGET SCENARIOS CACHES [env...]  — p0 only; returns the dry run's status.
dry() {
    local name="$1" target="$2" scen="$3" caches="$4"; shift 4
    local out="$BM/results/dry-run/run8-$name" rc
    rm -rf "$out"; mkdir -p "$out"
    (
        cd "$BM" || exit 1
        no_caps
        for kv in "$@"; do export "${kv?}"; done
        export BENCH_SCENARIO_ONLY="$scen" BENCH_RESULTS_DIR="$out"
        run_logged "dryrun-$name" just targets="$target" profiles=p0-plaintext caches="$caches" bench-dry-run
    )
    rc=$?
    [[ -f "$out/SUMMARY.md" ]] && cp "$out/SUMMARY.md" "$LOGS/dryrun-$name-SUMMARY.md"
    return "$rc"
}

# matrix NAME DIR TARGET PROFILES CACHES SCENARIOS [env...]
matrix() {
    local name="$1" dir="$2" target="$3" profiles="$4" caches="$5" scen="$6"; shift 6
    fresh_tree "$dir"
    (
        cd "$BM" || exit 1
        no_caps
        for kv in "$@"; do export "${kv?}"; done
        export BENCH_SCENARIO_ONLY="$scen" BENCH_RESULTS_DIR="$dir"
        run_logged "$name" just targets="$target" profiles="$profiles" caches="$caches" \
            repeat="$REPEAT" bench-matrix
    )
}

# ---------------------------------------------------------------------------
# the passes
# ---------------------------------------------------------------------------
pass_setup() {
    # Run 7's trees are the comparison: keep them, untouched, out of run 8's packs.
    if [[ ! -f "$STATE/archived" && -d "$BM/results" ]] \
       && [[ -n "$(ls -A "$BM/results" 2>/dev/null)" ]]; then
        local dest
        dest="$BENCH_DIR/archive/results-run7-$(date -u +%Y%m%dT%H%M%SZ)"
        mkdir -p "$BENCH_DIR/archive"
        mv "$BM/results" "$dest"
        note "run 7's results moved to ${dest} (untouched)"
    fi
    for f in "$BM"/results-*.tar.xz; do
        [[ -e "$f" && ! -f "$STATE/archived" ]] && mv "$f" "$BENCH_DIR/archive/"
    done
    touch "$STATE/archived"

    if [[ -d "$AX/.git" ]] && ! git -C "$AX" diff --quiet; then
        git -C "$AX" diff --stat > "$LOGS/setup-discarded-local-changes.txt"
        git -C "$AX" checkout -- .
        note "discarded local edits in the axiam checkout (list: logs/run8/setup-discarded-local-changes.txt)"
    fi
    run_logged setup-checkouts "$HERE/03-checkouts.sh" || fatal "03-checkouts.sh failed (see logs/run8/setup-checkouts.log)"
    if [[ -f "$BENCH_DIR/logs/product-drift.txt" ]]; then
        cp "$BENCH_DIR/logs/product-drift.txt" "$LOGS/product-drift.txt"
        note "harness product source differs from $AXIAM_TAG (accepted; list in logs/run8/product-drift.txt) — the image measured is the published one, by digest"
    fi

    # The harness changes run 8 depends on must be in the checkout.
    grep -q 'TOKEN_PER_MIN:-100000000' "$BM/targets/axiam/docker-compose.yml" \
        || fatal "the checkout still neutralizes AXIAM's limits at 1,000,000/min (runbook §15.7): pull main"
    grep -q 'BENCH_KC_EXTRA_ARGS' "$BM/targets/keycloak/docker-compose.yml" \
        || fatal "the Keycloak target has no BENCH_KC_EXTRA_ARGS passthrough: pull main"
    grep -q 'BENCH_KC_EXPECT_ARGON2' "$BM/runner/seed.sh" \
        || fatal "runner/seed.sh does not verify Keycloak's hash parameters: pull main"

    run_logged setup-verify "$HERE/04-verify.sh"
    local fails=$?
    (( fails == 0 )) || fatal "04-verify.sh reported $fails FAIL line(s): ~/bench/logs/verify.txt"
    run_logged setup-qualify "$HERE/05-qualify.sh"
    local q=$?
    case "$q" in
        0) note "qualification: PROCEED — compare its sysbench figure with run 7's 71,331 events/s" ;;
        3) fatal "05-qualify.sh says RECREATE the VM (noisy host): ~/bench/logs/qualify.txt" ;;
        *) note "qualification: exit $q (WATCH) — continuing; read ~/bench/logs/qualify.txt into the notes" ;;
    esac
    cp "$BENCH_DIR/logs/qualify.txt" "$LOGS/qualify.txt" 2>/dev/null || true
    done_mark setup
}

pass_preflight() {
    cd "$BM" || fatal "no $BM"
    run_logged preflight just bench-certs || fatal "bench-certs failed"
    # shellcheck source=run7-pins.env
    source "$HERE/run7-pins.env"
    unset BENCH_AXIAM_IMAGE
    run_logged preflight bash runner/pull-pinned-images.sh results/provenance \
        || fatal "an image could not be pulled (docker login ghcr.io / docker login?)"
    load_pins
    grep -q "server:${AXIAM_TAG#v} " results/provenance/images.txt \
        || fatal "images.txt does not show ghcr.io/ilpanich/axiam/server:${AXIAM_TAG#v}"
    grep -q "408eb8e5c9436670525e2bc2634b1e50ba74ce1b447eaf0094c35f73b67f9cb6" results/provenance/images.txt \
        || fatal "SurrealDB is not run 7's pinned 4.0.1 digest (run7-pins.env)"

    # SurrealDB 4.0.2 was released after run 7 and has no pin yet: pull it by tag
    # once, record the digest it resolved to, and use that digest from here on.
    if docker pull "$SURREAL_402_TAG" >>"$LOGS/preflight.log" 2>&1; then
        local ref ver
        ref="$(docker inspect --format '{{index .RepoDigests 0}}' "$SURREAL_402_TAG")"
        ver="$(docker run --rm "$ref" version 2>&1 | head -1)"
        if [[ "$ver" == 4.0.2* ]]; then
            printf '%s\n' "$ref" > "$ROUND/surreal-4.0.2.ref"
            printf '%s  %s\n' "$ref" "$ver" | tee -a results/provenance/images.txt > "$LOGS/surreal-4.0.2.txt"
            note "SurrealDB 4.0.2 pinned for this run: $ref"
        else
            rm -f "$ROUND/surreal-4.0.2.ref"
            note "the v4.0.2 tag reports '$ver', not 4.0.2 — the surreal402 pass will be skipped"
        fi
    else
        note "cannot pull $SURREAL_402_TAG — the surreal402 pass will be skipped"
    fi
    cp results/provenance/images.txt "$LOGS/images.txt"
    run_logged preflight bash runner/record-provenance.sh || fatal "record-provenance.sh failed"
    steal_log_on
    done_mark preflight
}

pass_control() {
    if ! dry control axiam "$CONTROL" default; then
        skip_mark control "its dry run failed (logs/run8/dryrun-control-SUMMARY.md)"; return 0
    fi
    local ok=1
    matrix control-2x2 "$OUT/control-4.0.1-caps-2x2" axiam p0-plaintext default "$CONTROL" || ok=0
    matrix control-4x4 "$OUT/control-4.0.1-caps-4x4" axiam p0-plaintext default "$LOGIN" \
        BENCH_CPUS=4 BENCH_DB_CPUS=4 || ok=0
    if (( ok )); then done_mark control; else skip_mark control "a control matrix stopped (logs/run8/control-*.log)"; fi
    pack
}

pass_rl() {
    if ! dry rl axiam "$RL_CELLS" default; then
        skip_mark rl "its dry run failed (logs/run8/dryrun-rl-SUMMARY.md)"; return 0
    fi
    local ok=1
    matrix rl-2x2 "$OUT/axiam-rl-raised-caps-2x2" axiam "p0-plaintext p2-tls13 p3-mtls" default "$RL_CELLS" || ok=0
    matrix rl-4x4 "$OUT/axiam-rl-raised-caps-4x4" axiam p0-plaintext default "$RL_CELLS" \
        BENCH_CPUS=4 BENCH_DB_CPUS=4 || ok=0
    matrix rl-ws-2x2 "$OUT/axiam-rl-raised-ws-caps-2x2" axiam p0-plaintext default "$RL_CELLS" \
        AXIAM__DB__ENGINE=ws || ok=0
    if (( ok )); then done_mark rl; else skip_mark rl "an rl matrix stopped (logs/run8/rl-*.log)"; fi
    pack
}

pass_kc_argon2() {
    # 1. Which spelling of the SPI options does this Keycloak accept? The dry run
    #    seeds with BENCH_KC_EXPECT_ARGON2, so it passes only if the bench user's
    #    stored hash really is argon2 m=19456 t=2 p=1.
    local args=""
    if dry kc-argon2 keycloak "$LOGIN" default \
         "BENCH_KC_EXTRA_ARGS=$KC_ARGS_NEW" "BENCH_KC_EXPECT_ARGON2=$KC_AXIAM_ARGON2"; then
        args="$KC_ARGS_NEW"
    elif dry kc-argon2-legacy keycloak "$LOGIN" default \
         "BENCH_KC_EXTRA_ARGS=$KC_ARGS_OLD" "BENCH_KC_EXPECT_ARGON2=$KC_AXIAM_ARGON2"; then
        args="$KC_ARGS_OLD"
    else
        skip_mark kc-argon2 "Keycloak did not hash with m=19456 t=2 p=1 under either option spelling (logs/run8/dryrun-kc-argon2*-SUMMARY.md, the seed line '[seed/keycloak] … password hash')"
        return 0
    fi
    printf '%s\n' "$args" > "$LOGS/kc-argon2-args.txt"
    note "Keycloak accepts: $args"
    # 2. The shipped parameters, verified the same way, as the same-day control.
    local ok=1
    matrix kc-shipped-2x2 "$OUT/keycloak-argon2-shipped-caps-2x2" keycloak p0-plaintext default "$LOGIN" \
        "BENCH_KC_EXPECT_ARGON2=$KC_SHIPPED_ARGON2" || ok=0
    matrix kc-axiam-2x2 "$OUT/keycloak-argon2-axiam-params-caps-2x2" keycloak p0-plaintext default "$LOGIN" \
        "BENCH_KC_EXTRA_ARGS=$args" "BENCH_KC_EXPECT_ARGON2=$KC_AXIAM_ARGON2" || ok=0
    matrix kc-shipped-4x4 "$OUT/keycloak-argon2-shipped-caps-4x4" keycloak p0-plaintext default "$LOGIN" \
        "BENCH_KC_EXPECT_ARGON2=$KC_SHIPPED_ARGON2" BENCH_CPUS=4 BENCH_DB_CPUS=4 || ok=0
    matrix kc-axiam-4x4 "$OUT/keycloak-argon2-axiam-params-caps-4x4" keycloak p0-plaintext default "$LOGIN" \
        "BENCH_KC_EXTRA_ARGS=$args" "BENCH_KC_EXPECT_ARGON2=$KC_AXIAM_ARGON2" BENCH_CPUS=4 BENCH_DB_CPUS=4 || ok=0
    if (( ok )); then done_mark kc-argon2; else skip_mark kc-argon2 "a Keycloak matrix stopped (logs/run8/kc-*.log)"; fi
    pack
}

pass_surreal402() {
    local img="${RUN8_SURREALDB_402:-}"
    [[ -n "$img" ]] || { skip_mark surreal402 "no verified SurrealDB 4.0.2 image (see the preflight notes)"; return 0; }
    (cd "$BM" && just target=axiam bench-down >/dev/null 2>&1)
    if ! dry surreal402 axiam "$CORE" default BENCH_SURREALDB_IMAGE="$img"; then
        skip_mark surreal402 "AXIAM 1.4.0 does not pass its dry run on SurrealDB 4.0.2 (logs/run8/dryrun-surreal402-SUMMARY.md) — a finding"
        return 0
    fi
    local ok=1
    matrix surreal402-2x2 "$OUT/axiam-surreal-4.0.2-caps-2x2" axiam p0-plaintext default "$CORE" \
        BENCH_SURREALDB_IMAGE="$img" || ok=0
    matrix surreal402-strict-2x2 "$OUT/axiam-surreal-4.0.2-strict-caps-2x2" axiam p0-plaintext strict "$CORE" \
        BENCH_SURREALDB_IMAGE="$img" || ok=0
    matrix surreal402-4x4 "$OUT/axiam-surreal-4.0.2-caps-4x4" axiam p0-plaintext default "$CORE" \
        BENCH_SURREALDB_IMAGE="$img" BENCH_CPUS=4 BENCH_DB_CPUS=4 || ok=0
    (cd "$BM" && just target=axiam bench-down >/dev/null 2>&1)
    if (( ok )); then done_mark surreal402; else skip_mark surreal402 "a 4.0.2 matrix stopped (logs/run8/surreal402-*.log)"; fi
    pack
}

pass_diag335() {
    # Not a measurement: why 1.4.0 fails password login on 3.3.5 under load.
    # The logs stay in ~/bench/logs/run8 (fetched, never packed: they may name
    # the bench user). One measured login cell, then the logs, then teardown.
    local img="$RUN7_SURREALDB_335" dir="$OUT/axiam-surreal-3.3.5-diag"
    (cd "$BM" && just target=axiam bench-down >/dev/null 2>&1)
    docker pull "$img" >>"$LOGS/diag335.log" 2>&1 || { skip_mark diag335 "cannot pull $img"; return 0; }
    fresh_tree "$dir"
    local rc=0
    (
        cd "$BM" || exit 1
        no_caps
        export BENCH_SURREALDB_IMAGE="$img" BENCH_RESULTS_DIR="$dir"
        just target=axiam profile=p0-plaintext bench-up || exit 1
        just target=axiam profile=p0-plaintext bench-seed || exit 1
        just target=axiam profile=p0-plaintext scenario="$LOGIN" bench-run
        r=$?
        # A second, single login after the load: does the account still log in?
        just target=axiam profile=p0-plaintext scenario="$LOGIN" dry=1 bench-run
        exit "$r"
    ) >>"$LOGS/diag335.log" 2>&1 || rc=$?
    docker logs --timestamps bench-axiam-server > "$LOGS/diag335-axiam-server.log" 2>&1 || true
    docker logs --timestamps bench-axiam-surrealdb > "$LOGS/diag335-surrealdb.log" 2>&1 || true
    grep -oE '" [1-5][0-9]{2} |status[=:"]+ *[1-5][0-9]{2}' "$LOGS/diag335-axiam-server.log" 2>/dev/null \
        | grep -oE '[1-5][0-9]{2}' | sort | uniq -c | sort -rn > "$LOGS/diag335-status-counts.txt" || true
    (cd "$BM" && just target=axiam bench-down >/dev/null 2>&1)
    done_mark diag335
    note "diag335: k6 exit $rc; logs in logs/run8/diag335-*.log, status counts in diag335-status-counts.txt"
    pack
}

pass_close() {
    cd "$BM" || return 1
    pkill -f 'vmstat -n -t 10' 2>/dev/null || true
    run_logged close bash runner/record-provenance.sh -after || true
    local steal
    steal="$(awk 'NR==2 {for (i=1;i<=NF;i++) if ($i=="st") c=i; next} c && $1 ~ /^[0-9]+$/ {s+=$c; n++; if ($c>5) hi++} END {if (n) printf "mean %.2f %% over %d samples; %d samples above 5 %%", s/n, n, hi; else print "no samples"}' results/provenance/vmstat-steal.txt 2>/dev/null)"
    {
        echo "# Run 8 notes (written by run8.sh; add what the files cannot say)"
        echo
        echo "- Generated:          $(ts)"
        echo "- Host:               the run-7 instance, not restarted; $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2- | sed 's/^ //'), $(nproc) vCPUs"
        echo "- Qualification:      $(tr '\n' ' ' < "$BENCH_DIR/logs/qualify.txt" 2>/dev/null | cut -c1-300) (run 7: 71,331 events/s)"
        echo "- Steal during run:   $steal"
        echo "- AXIAM:              $AXIAM_TAG; harness $AXIAM_REF @ $(git -C "$AX" rev-parse --short=12 HEAD)"
        echo "- Product drift:      $([[ -f "$LOGS/product-drift.txt" ]] && echo "harness crates/Cargo.* differ from $AXIAM_TAG (logs/run8/product-drift.txt); proto/ identical; image = published $AXIAM_TAG by digest" || echo "none")"
        echo "- SurrealDB 4.0.2:    $(cat "$ROUND/surreal-4.0.2.ref" 2>/dev/null || echo 'not pinned')"
        echo "- Keycloak Argon2:    $(cat "$LOGS/kc-argon2-args.txt" 2>/dev/null || echo 'not applied'); every cell's meta.json carries credential_hash"
        echo "- Cell pause:         ${BENCH_CELL_PAUSE}s"
        echo "- Passes:"
        for p in $ALL_PASSES; do
            if [[ -f "$STATE/$p.done" ]]; then echo "    $p: done $(cat "$STATE/$p.done")"
            elif [[ -f "$STATE/$p.skipped" ]]; then echo "    $p: SKIPPED $(cat "$STATE/$p.skipped")"
            elif [[ "$p" == close ]]; then echo "    close: this file"
            else echo "    $p: not run"; fi
        done
    } > results/RUN-NOTES.md
    cp results/RUN-NOTES.md "$LOGS/RUN-NOTES.md"
    pack
    done_mark close
    note "Run 8 complete. From your PC: ./run.sh fetch ~/axiam-results-run8"
}

# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------
estimate() {  # minutes: ~3 min per cell with the 10 s pause, plus bring-ups and dry runs
    case "$1" in
        setup) echo 20 ;; preflight) echo 15 ;;
        control) echo $(( 5 * REPEAT * 3 + 10 )) ;;
        rl) echo $(( 10 * REPEAT * 3 + 10 )) ;;
        kc-argon2) echo $(( 4 * REPEAT * 3 + 20 )) ;;
        surreal402) echo $(( 36 * REPEAT * 3 + 15 )) ;;
        diag335) echo 15 ;; close) echo 10 ;;
    esac
}

list() {
    local total=0 m
    printf '%-11s %-9s %s\n' pass state estimate
    for p in $ALL_PASSES; do
        m="$(estimate "$p")"
        local st="todo"
        [[ -f "$STATE/$p.done" ]] && st="done"
        [[ -f "$STATE/$p.skipped" ]] && st=skipped
        [[ "$st" == todo ]] && total=$((total + m))
        printf '%-11s %-9s %dh%02d\n' "$p" "$st" $((m / 60)) $((m % 60))
    done
    printf 'remaining, about %dh%02d (REPEAT=%s)\n' $((total / 60)) $((total % 60)) "$REPEAT"
}

case "${1:-}" in
    --list) list; exit 0 ;;
    --redo)
        [[ -n "${2:-}" ]] || die "--redo needs a pass name"
        [[ " $ALL_PASSES " == *" $2 "* ]] || die "unknown pass '$2' (one of: $ALL_PASSES)"
        rm -f "$STATE/$2.done" "$STATE/$2.skipped" "$STATE/close.done"
        note "forgot pass $2"; shift 2 ;;
    -h|--help) sed -n '3,/^set -uo/p' "${BASH_SOURCE[0]}" | grep '^#' | sed 's/^# \{0,1\}//'; exit 0 ;;
    "") ;;
    *) die "unknown argument '$1' (try --help)" ;;
esac

if [[ -z "${TMUX:-}" && "${RUN8_ALLOW_NO_TMUX:-0}" != "1" ]]; then
    die "Run this inside tmux (tmux new -s bench). RUN8_ALLOW_NO_TMUX=1 overrides."
fi
need just; need docker; need k6; need jq; need git

wanted="${PASSES:-$ALL_PASSES}"
note "run 8 starting — $AXIAM_TAG, harness $AXIAM_REF, REPEAT=$REPEAT, pause ${BENCH_CELL_PAUSE}s"
list | tee -a "$log_main"

for p in $ALL_PASSES; do
    if is_settled "$p"; then continue; fi
    if [[ " setup preflight close " != *" $p "* && " $wanted " != *" $p "* ]]; then
        note "PASS $p: not in PASSES, left for later"; continue
    fi
    for need_done in setup preflight; do
        [[ "$p" == "$need_done" ]] && break
        [[ -f "$STATE/$need_done.done" ]] || fatal "$need_done is not done; it must pass before $p"
    done
    [[ "$p" == close ]] || load_pins
    [[ "$p" == setup || "$p" == close ]] || steal_log_on
    note "PASS $p: starting (estimate $(estimate "$p") min)"
    touch "$STATE/$p.running"
    "pass_${p//-/_}"
done
