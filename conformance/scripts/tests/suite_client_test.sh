#!/usr/bin/env bash
# suite_client_test.sh — how the harness talks to the suite (P-2,
# claude_dev/axiam-tech-vm-runbook.md §3.3).
#
# Run:  bash conformance/scripts/tests/suite_client_test.sh
#
# Pins lib-env.sh's suite_curl_init:
#   - TLS verification is skipped for the local pinned suite's host names, and
#     for nothing else;
#   - SUITE_API_TOKEN reaches curl as `-H @file`, never on the command line,
#     through a mode-600 file that suite_curl_cleanup removes;
#   - a token is refused over http, to a local (unverified) suite, and when it is
#     not a plain bearer token — a newline would forge a second header.
# SC2016: the grep patterns are literal source text, single-quoted on purpose.
# shellcheck disable=SC2015,SC2016
set -u

HERE_TEST="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=conformance/scripts/lib-env.sh
. "$HERE_TEST/../lib-env.sh"

fails=0
checks=0
fail() { fails=$((fails + 1)); printf 'FAIL: %s\n' "$*"; }
ok()   { checks=$((checks + 1)); }
has()  { local x; for x in "${SUITE_CURL[@]}"; do [[ "$x" = "$1" ]] && return 0; done; return 1; }

HOSTED="https://www.certification.openid.net"
LOCAL="https://localhost.emobix.co.uk:8442"

# --- local vs remote ------------------------------------------------------
for url in "$LOCAL" https://localhost:8442 https://127.0.0.1:8442 "https://[::1]:8442" https://host.docker.internal:8442; do
  suite_is_local "$url" && ok || fail "$url should be local"
done
for url in "$HOSTED" https://localhost.emobix.co.uk.evil.example https://evil.example/localhost "https://localhost@evil.example/" ""; do
  suite_is_local "$url" && fail "'$url' must not be local" || ok
done

unset SUITE_API_TOKEN
suite_curl_init "$LOCAL" && has -k && ok || fail "local suite: expected -k"
suite_curl_init "$HOSTED" && ! has -k && ok || fail "hosted suite: -k must not be used"
[[ -z "$SUITE_CURL_HEADER_FILE" ]] && ok || fail "no token: no header file expected"

# --- the token ------------------------------------------------------------
export SUITE_API_TOKEN="abc.DEF-123_~+/="
if suite_curl_init "$HOSTED"; then
  ok
  f="$SUITE_CURL_HEADER_FILE"
  has "-H" && has "@$f" && ok || fail "token: expected -H @<file>"
  for x in "${SUITE_CURL[@]}"; do
    case "$x" in *"$SUITE_API_TOKEN"*) fail "token on the command line: $x" ;; esac
  done
  [[ "$(stat -c %a "$f")" = 600 ]] && ok || fail "header file mode is $(stat -c %a "$f"), not 600"
  [[ "$(cat "$f")" = "Authorization: Bearer $SUITE_API_TOKEN" ]] && ok || fail "header file content"
  suite_curl_cleanup
  [[ ! -e "$f" ]] && ok || fail "suite_curl_cleanup left $f"
else
  fail "hosted suite with a valid token was refused"
fi

refused() { # refused <url> <description>
  local err rc
  err="$(suite_curl_init "$1" 2>&1 >/dev/null)"; rc=$?
  [[ "$rc" = 2 ]] && [[ "$(printf '%s\n' "$err" | wc -l)" = 1 ]] && ok || fail "$2: expected one-line refusal and status 2, got $rc: $err"
}
refused "http://www.certification.openid.net" "token over http"
refused "$LOCAL" "token to the unverified local suite"
for bad in $'tok\nX-Evil: 1' 'tok en' 'tok;rm' $'tok\r'; do
  SUITE_API_TOKEN="$bad"; refused "$HOSTED" "malformed token $(printf %q "$bad")"
done
unset SUITE_API_TOKEN

# --- the scripts use the helper -------------------------------------------
for s in run-plan.sh run-some.sh; do
  grep -q 'suite_curl_init "$BASE" || exit 2' "$HERE_TEST/../$s" && ok || fail "$s does not call suite_curl_init"
  grep -q 'trap suite_curl_cleanup EXIT' "$HERE_TEST/../$s" && ok || fail "$s does not clean up the header file"
  grep -q 'curl -sS -k' "$HERE_TEST/../$s" && fail "$s still hard-codes curl -k" || ok
done

echo "suite_client_test: $checks passed, $fails failed"
[[ "$fails" = 0 ]]
