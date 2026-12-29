#!/usr/bin/env bash
# run-plan.sh — drive one FAPI 2.0 test plan through the OIDF suite's API and
# collect its result (X5.2).
#
# The suite is normally driven from its web UI. This script uses the same HTTP
# API the UI does, because a run that can only be reproduced by clicking is not
# evidence anybody else can regenerate — and regenerating it is the entire
# argument of §X5.3's digest-pinned submission.
#
# What it does NOT do is decide whether the result is good. It records what the
# suite said, including failures, and exits non-zero when any test did not pass.
# Interpreting a failure is `conformance-report`'s job and the runbook's.
#
# Usage: run-plan.sh <rendered-plan.json> <plan-name> [output-dir]
set -euo pipefail

HERE="$(cd "$(dirname "$0")/.." && pwd)"
PLAN_CONFIG="${1:?usage: run-plan.sh <rendered-plan.json> <plan-name> [output-dir]}"
PLAN_NAME="${2:?plan name, e.g. fapi2-security-profile-final-test-plan}"
OUT_DIR="${3:-$HERE/.run/results}"

# shellcheck disable=SC1091
SCRIPTS_DIR="$(cd "$(dirname "$0")" && pwd)"
. "$SCRIPTS_DIR/lib-env.sh"
conf_load

# Numeric knobs are checked BEFORE anything else happens, and before they reach
# `$(( ... ))`, where a non-numeric value is code (R101W4-02; conf_require_uint
# says how). `10#` pins base 10 so a leading zero is not read as octal.
conf_require_uint CONFORMANCE_SUITE_WAIT "${CONFORMANCE_SUITE_WAIT:-180}" || exit 2
conf_require_uint CONFORMANCE_MODULE_TIMEOUT "${CONFORMANCE_MODULE_TIMEOUT:-300}" || exit 2
suite_wait=$((10#${CONFORMANCE_SUITE_WAIT:-180}))
module_timeout=$((10#${CONFORMANCE_MODULE_TIMEOUT:-300}))

BASE="${SUITE_BASE_URL:-https://localhost.emobix.co.uk:8442}"
mkdir -p "$OUT_DIR"

# The local pinned suite or the hosted one: verification, and the hosted
# suite's bearer token, are decided in one place (lib-env.sh, suite_curl_init).
trap suite_curl_cleanup EXIT
suite_curl_init "$BASE" || exit 2
CURL=("${SUITE_CURL[@]}")

echo "[run-plan] suite: $BASE"
echo "[run-plan] plan:  $PLAN_NAME"
echo "[run-plan] config: $PLAN_CONFIG"

# Wait for the suite rather than probe it once. `-f` matters: the suite's nginx
# answers `502 Bad Gateway` while its JVM boots (for ~20s after the truststore
# restart `conformance-up` performs), and curl without `-f` exits 0 on that, so
# a plan POST made in that window got an HTML error page back and created
# nothing — run 37276852665, all three variants, after a probe that "passed".
suite_deadline=$(( $(date +%s) + suite_wait ))
until "${CURL[@]}" -f --max-time 10 "$BASE/api/runner/available" >/dev/null 2>&1; do
  if [[ "$(date +%s)" -ge "$suite_deadline" ]]; then
    echo "[run-plan] the suite is not answering at $BASE after ${suite_wait}s" >&2
    if suite_is_local "$BASE"; then
      echo "[run-plan] run 'just conformance-up' first (it takes ~60s to become ready)" >&2
    else
      echo "[run-plan] check SUITE_BASE_URL and SUITE_API_TOKEN (the hosted suite answers 401 without a valid token)" >&2
    fi
    exit 1
  fi
  sleep 3
done

# --- create the plan ------------------------------------------------------
#
# The variant lives INSIDE the config file (its "variant" object), and the
# suite also accepts it as a query parameter. Sending it in one place only —
# the file — means the committed template is the single source of truth for
# which variant a given plan config represents, so a plan cannot be run under a
# variant its own comments contradict.
VARIANT=$(python3 -c 'import json,sys; print(json.dumps(json.load(open(sys.argv[1])).get("variant", {})))' "$PLAN_CONFIG")

PLAN_RESP=$("${CURL[@]}" -X POST \
  "$BASE/api/plan?planName=$PLAN_NAME&variant=$(python3 -c 'import sys,urllib.parse; print(urllib.parse.quote(sys.argv[1]))' "$VARIANT")" \
  -H "Content-Type: application/json" \
  --data-binary "@$PLAN_CONFIG")

PLAN_ID=$(python3 -c 'import json,sys; print(json.loads(sys.stdin.read()).get("id",""))' <<<"$PLAN_RESP" 2>/dev/null || true)
if [[ -z "$PLAN_ID" ]]; then
  echo "[run-plan] the suite would not create the plan. Response:" >&2
  echo "$PLAN_RESP" >&2
  exit 1
fi
echo "[run-plan] plan id: $PLAN_ID"
echo "[run-plan] follow along at $BASE/plan-detail.html?plan=$PLAN_ID"

# --- run every module in the plan ----------------------------------------
#
# A FAPI 2.0 OP plan is dozens of modules. Several are interactive by
# construction (they need a browser to complete an authorization), and those
# CANNOT be driven from here — the suite marks them WARNING/REVIEW and a human
# finishes them in the UI. That is a property of the profile, not a gap in this
# script, and the runbook explains which ones and why.
MODULES=$("${CURL[@]}" "$BASE/api/plan/$PLAN_ID" \
  | python3 -c 'import json,sys; print("\n".join(m["testModule"] for m in json.load(sys.stdin).get("modules", [])))')

MODULE_COUNT=$(printf '%s\n' "$MODULES" | grep -c . || true)
echo "[run-plan] $MODULE_COUNT modules in this plan"

RESULTS_JSON="$OUT_DIR/$(basename "$PLAN_CONFIG" .json).results.json"
: > "$RESULTS_JSON.tmp"

# Said once, and only after half a minute: a driver that is running needs a few
# seconds, and without one every interactive module sits out its whole timeout.
hinted=""
hint_driver() {
  [[ -z "$hinted" ]] && [[ "$status" = "WAITING" ]] && [[ "$(date +%s)" -ge "$1" ]] || return 0
  hinted=1
  printf '\n[run-plan] this module waits for a browser: run "just conformance-drive" in a second terminal\n' >&2
  [[ -z "${SUITE_API_TOKEN:-}" ]] || echo "[run-plan] (export SUITE_API_TOKEN there too)" >&2
}

i=0
while IFS= read -r module; do
  [[ -n "$module" ]] || continue
  i=$((i + 1))
  printf '[run-plan] (%d/%d) %s ... ' "$i" "$MODULE_COUNT" "$module"

  TEST_RESP=$("${CURL[@]}" -X POST \
    "$BASE/api/runner?test=$module&plan=$PLAN_ID" -H "Content-Type: application/json")
  TEST_ID=$(python3 -c 'import json,sys; print(json.loads(sys.stdin.read()).get("id",""))' <<<"$TEST_RESP" 2>/dev/null || true)
  if [[ -z "$TEST_ID" ]]; then
    echo "COULD NOT START"
    printf '{"module":"%s","status":"COULD_NOT_START"}\n' "$module" >> "$RESULTS_JSON.tmp"
    continue
  fi

  # Poll to completion.
  #
  # The cap is generous for two reasons. An interactive module sits in WAITING
  # until the browser driver acts; and several FAPI modules *deliberately*
  # sleep — `ensure-token-endpoint-fails-with-expired-auth-code` waits 62
  # seconds for a code to expire, and the `request_uri` expiry modules wait out
  # the 60-second PAR window. 180 seconds was tight enough that a module doing
  # one of those plus a sign-in hop could reach the deadline while still
  # perfectly healthy.
  deadline=$(( $(date +%s) + module_timeout ))
  hint_at=$(( $(date +%s) + 30 ))
  status=""
  while [[ "$(date +%s)" -lt "$deadline" ]]; do
    INFO=$("${CURL[@]}" "$BASE/api/info/$TEST_ID" 2>/dev/null || echo '{}')
    status=$(python3 -c 'import json,sys; print(json.loads(sys.stdin.read() or "{}").get("status",""))' <<<"$INFO" 2>/dev/null || true)
    case "$status" in
      FINISHED|INTERRUPTED) break ;;
    esac
    hint_driver "$hint_at"
    sleep 2
  done

  # A module that reached the deadline is still RUNNING or WAITING inside the
  # suite, and the plan's `alias` is a single callback path that exactly one
  # test may own. Starting the next module while this one still holds it makes
  # the suite evict this one — "Stopping test due to alias conflict - before
  # this test finished" — which is how a timed-out module took its *successor's*
  # start with it and why ten modules across the two lanes carried that message
  # rather than a verdict.
  #
  # So hand the alias back explicitly instead of letting the next `POST
  # /api/runner` take it. Best-effort and deliberately unchecked: if the suite
  # version in use does not expose this, the run is exactly as it was before.
  case "$status" in
    FINISHED|INTERRUPTED) ;;
    *)
      "${CURL[@]}" -X DELETE "$BASE/api/runner/$TEST_ID" >/dev/null 2>&1 || true
      ;;
  esac

  # `or ""` and not `.get("result","")`: a module that has not finished carries
  # an explicit JSON null, and .get() returns the null rather than the default —
  # so this printed the literal string "None" for every unfinished module, which
  # is not a status the suite has ever produced and sent the first reader of
  # these logs looking for it in upstream's source.
  RESULT=$(python3 -c 'import json,sys; print(json.loads(sys.stdin.read() or "{}").get("result") or "")' <<<"$INFO" 2>/dev/null || true)

  # A module still in WAITING is waiting for a BROWSER, not running slowly.
  # Recording that distinctly is the difference between "AXIAM did not answer"
  # and "nobody has completed the authorization yet" — the report grades those
  # very differently, and conflating them is how an interactive module gets
  # written up as a failure.
  DISPLAY="${RESULT:-${status:-TIMEOUT}}"
  [[ -z "$RESULT" ]] && [[ "$status" = "WAITING" ]] && DISPLAY="WAITING (interactive)"
  echo "$DISPLAY"
  python3 - "$module" "$TEST_ID" "${status:-TIMEOUT}" "${RESULT:-}" >> "$RESULTS_JSON.tmp" <<'PY'
import json, sys
print(json.dumps({
    "module": sys.argv[1],
    "testId": sys.argv[2],
    "status": sys.argv[3],
    "result": sys.argv[4],
}))
PY
done <<<"$MODULES"

python3 - "$RESULTS_JSON.tmp" "$RESULTS_JSON" "$PLAN_ID" "$PLAN_NAME" <<'PY'
import json, sys
src, dst, plan_id, plan_name = sys.argv[1:5]
modules = [json.loads(line) for line in open(src) if line.strip()]
json.dump({"planId": plan_id, "planName": plan_name, "modules": modules},
          open(dst, "w"), indent=2)
PY
rm -f "$RESULTS_JSON.tmp"
echo "[run-plan] wrote $RESULTS_JSON"

# Exit non-zero if anything did not pass. A harness that exits 0 on a red plan
# is a harness that gets wired into CI and then silently stops meaning anything.
FAILED=$(python3 -c '
import json,sys
d = json.load(open(sys.argv[1]))
bad = [m for m in d["modules"] if m.get("result") not in ("PASSED", "SKIPPED")]
print(len(bad))
' "$RESULTS_JSON")
if [[ "$FAILED" != "0" ]]; then
  echo "[run-plan] $FAILED module(s) did not pass — see 'just conformance-report'" >&2
  exit 2
fi
echo "[run-plan] all modules passed"
