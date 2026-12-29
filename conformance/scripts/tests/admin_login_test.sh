#!/usr/bin/env bash
# admin_login_test.sh — lib-admin.sh's sign-in, with and without MFA.
#
# Run:  bash conformance/scripts/tests/admin_login_test.sh
#
# Drives the real functions and register-clients.sh against a stub that answers
# as AXIAM's login, mfa/verify and me handlers do; a TOTP code works once.
# shellcheck disable=SC2015
set -u

SCRIPTS="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d)"
STUB_PID=""
trap '[[ -n "$STUB_PID" ]] && kill "$STUB_PID"; rm -rf "$WORK"' EXIT

cat > "$WORK/stub.py" <<'PY'
import json, sys
from http.server import BaseHTTPRequestHandler, HTTPServer

used = set()
SESSION = {"X-CSRF-Token": "csrf-1", "Set-Cookie": "axiam_access=ok; Path=/; HttpOnly"}
USER = {"id": "u1", "email": "conformance-user@axiam.dev",
        "name": {"formatted": "C T"}, "phoneNumbers": [{"value": "1"}], "addresses": [{"formatted": "a"}]}
SLUGS = {"t-1": "organization", "t-cert": "certification"}
store = {"metadata": {"scim": {"formatted": "C T"}}}

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def reply(self, status, body, headers={}):
        self.send_response(status)
        for k, v in headers.items(): self.send_header(k, v)
        self.end_headers()
        self.wfile.write(json.dumps(body).encode())
    def handle_any(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        body = json.loads(raw) if raw else {}
        path = self.path.split("?")[0]
        with open(sys.argv[2], "a") as log: log.write(f"{self.command} {path}\n")
        if path == "/api/v1/auth/login":
            user = body["username_or_email"]
            if body["password"] != "pw": return self.reply(401, {})
            if user == "opaque": return self.reply(403, {"error": "opaque_required"})
            if user == "plain": return self.reply(200, {}, SESSION)
            if user == "unenrolled": return self.reply(403, {"mfa_setup_required": True, "setup_token": "s"})
            methods = ["webauthn"] if user == "passkey" else ["totp"]
            return self.reply(202, {"mfa_required": True, "challenge_token": "ch-1", "available_methods": methods})
        if path == "/api/v1/auth/mfa/verify":
            code = body.get("totp_code")
            if body.get("challenge_token") != "ch-1" or code != "123456" or code in used:
                return self.reply(401, {})
            used.add(code)
            return self.reply(200, {}, SESSION)
        if "axiam_access=ok" not in self.headers.get("Cookie", ""): return self.reply(401, {})
        if self.command != "GET" and self.headers.get("X-CSRF-Token") != "csrf-1": return self.reply(403, {})
        tenant = self.headers.get("X-Axiam-Tenant", "t-1")
        with open(sys.argv[2], "a") as log: log.write(f"tenant {tenant} {self.command} {path}\n")
        if tenant not in SLUGS: return self.reply(403, {"error": "authorization_denied"})
        if path == "/api/v1/auth/me":
            return self.reply(200, {"user": {**USER, "tenant_id": tenant, "tenant_slug": SLUGS[tenant]}})
        if path == "/api/v1/organizations": return self.reply(200, {"items": [{"slug": "acme", "id": "o1"}]})
        if path.endswith("/settings"): return self.reply(200, {"oidc": {"sensitive_scopes_enabled": True}})
        if path == "/api/v1/oauth2-clients": return self.reply(201, {"client_id": "c", "client_secret": "s"})
        store["metadata"].update(body.get("metadata") or {})
        self.reply(200, {**USER, **store})
    do_GET = do_POST = do_PUT = do_PATCH = handle_any

server = HTTPServer(("127.0.0.1", 0), H)
open(sys.argv[1], "w").write(str(server.server_port))
server.serve_forever()
PY

fails=0
checks=0
ok()   { checks=$((checks + 1)); }
fail() { fails=$((fails + 1)); printf 'FAIL: %s\n' "$*"; }

# A copy, so suite.local.env is written in the sandbox and not in the checkout.
mkdir "$WORK/conformance"
cp -R "$SCRIPTS" "$SCRIPTS/../suite.env" "$WORK/conformance/"

start_stub() { # a fresh stub: no TOTP code used yet
  [[ -n "$STUB_PID" ]] && kill "$STUB_PID"
  rm -f "$WORK/port" "$WORK/log"
  python3 "$WORK/stub.py" "$WORK/port" "$WORK/log" &
  STUB_PID=$!
  for _ in $(seq 50); do [[ -s "$WORK/port" ]] && break; sleep 0.1; done
  BASE="http://127.0.0.1:$(cat "$WORK/port")"
}

run() { # run <user> <stdin> <command...>: sets OUT and RC
  local user="$1" input="$2"; shift 2
  OUT="$(printf '%s' "$input" | env NO_PROXY=127.0.0.1 no_proxy=127.0.0.1 \
    AXIAM_ISSUER="$BASE" AXIAM_ADMIN_BASE_URL="$BASE" AXIAM_ADMIN_TOKEN='' \
    AXIAM_ADMIN_ORG_SLUG=acme AXIAM_ADMIN_USER="$user" AXIAM_ADMIN_PASSWORD="${PW-pw}" \
    AXIAM_TENANT_ID="${TENANT-}" \
    CURL_CA_BUNDLE=/dev/null "$@" 2>&1)"
  RC=$?
}
# shellcheck disable=SC2016 # expanded by the inner shell
LOGIN=(bash -euo pipefail -c 'HERE="$1"; . "$1/scripts/lib-env.sh"; conf_load; . "$1/scripts/lib-admin.sh"; admin_login' _ "$WORK/conformance")
expect() { # expect <status> <text> <description>
  [[ "$RC" = "$1" && "$OUT" = *"$2"* ]] && ok || fail "$3: status $RC, output: $OUT"
}

start_stub
run plain "" "${LOGIN[@]}";               expect 0 "tenant t-1 (organization)" "no MFA"
run mfa $'123 456\n' "${LOGIN[@]}";       expect 0 "tenant t-1 (organization)" "MFA, right code"
run mfa $'123456\n' "${LOGIN[@]}";        expect 1 "TOTP code refused with HTTP 401" "MFA, replayed code"
run mfa "" "${LOGIN[@]}";                 expect 1 "no TOTP code was given" "MFA, no code"
run passkey "" "${LOGIN[@]}";             expect 1 "has no TOTP factor" "passkey only"
run unenrolled "" "${LOGIN[@]}";          expect 1 "has not enrolled" "MFA setup required"
run opaque "" "${LOGIN[@]}";              expect 1 "requires OPAQUE" "OPAQUE required"
PW=wrong run plain "" "${LOGIN[@]}";      expect 1 "login failed with HTTP 401" "wrong password"
unset PW

# AXIAM_TENANT_ID is obeyed, and refused rather than replaced.
TENANT=t-cert run plain "" "${LOGIN[@]}"; expect 0 "tenant t-cert (certification)" "configured tenant"
TENANT=t-other run plain "" "${LOGIN[@]}"; expect 1 "cannot work in tenant t-other" "unreachable tenant"
unset TENANT

# Which CA curl gets: the harness's for the local rig, the system's elsewhere.
ca_for() { # ca_for <admin base url>
  # shellcheck disable=SC2016 # expanded by the inner shell
  env -u CURL_CA_BUNDLE AXIAM_ADMIN_BASE_URL="$1" AXIAM_ADMIN_TOKEN=t bash -c \
    'HERE="$1"; . "$1/scripts/lib-env.sh"; conf_load; . "$1/scripts/lib-admin.sh"
     admin_login >/dev/null; echo "${CURL_CA_BUNDLE:-system}"' _ "$WORK/conformance"
}
[[ "$(ca_for https://localhost:8444)" = "$WORK/conformance/certs/ca.crt" ]] && ok || fail "local rig: expected the harness CA"
[[ "$(ca_for https://id.example.com)" = system ]] && ok || fail "deployed AXIAM: expected the system trust store"

# The Basic lane creates clients AND the user with one sign-in, so one code.
start_stub
TENANT=t-cert run mfa $'123456\n' bash "$WORK/conformance/scripts/register-clients.sh" basic
expect 0 "conformance-user@axiam.dev is Active" "register-clients.sh basic with MFA"
[[ "$(grep -c '/auth/login$' "$WORK/log")" = 1 ]] && ok || fail "basic lane signed in more than once"
grep -q '^tenant t-cert POST /api/v1/oauth2-clients$' "$WORK/log" && ! grep -q '^tenant t-1 ' "$WORK/log" && ok \
  || fail "basic lane wrote outside the configured tenant"

echo "admin_login_test: $checks passed, $fails failed"
[[ "$fails" = 0 ]]
