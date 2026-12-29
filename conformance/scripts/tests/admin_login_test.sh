#!/usr/bin/env bash
# admin_login_test.sh — lib-admin.sh's sign-in, with and without MFA.
#
# Run:  bash conformance/scripts/tests/admin_login_test.sh
#
# Drives the real functions and register-clients.sh against a stub that answers
# as AXIAM's login, mfa/verify and me handlers do; a TOTP code works once. OPAQUE
# runs for real: the harness's client against axiam-opaque's server half.
# shellcheck disable=SC2015
set -u

SCRIPTS="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d)"
STUB_PID=""
trap '[[ -n "$STUB_PID" ]] && kill "$STUB_PID"; rm -rf "$WORK"' EXIT

REPO="$(cd "$SCRIPTS/../.." && pwd)"
(cd "$REPO" && cargo build --quiet --locked -p axiam-opaque --examples) || exit 1
EXAMPLES="$(cd "$REPO" && cargo metadata --no-deps --format-version 1 | jq -r .target_directory)/debug/examples"

cat > "$WORK/stub.py" <<'PY'
import json, subprocess, sys
from http.server import BaseHTTPRequestHandler, HTTPServer

used = set()
SESSION = {"X-CSRF-Token": "csrf-1", "Set-Cookie": "axiam_access=ok; Path=/; HttpOnly"}
USER = {"id": "u1", "email": "conformance-user@axiam.dev",
        "name": {"formatted": "C T"}, "phoneNumbers": [{"value": "1"}], "addresses": [{"formatted": "a"}]}
SLUGS = {"t-1": "organization", "t-cert": "certification", "t-strict": "strict"}
CLIENT, INTEROP = f"{sys.argv[3]}/client", f"{sys.argv[3]}/interop"
KSF = {"suite": "ristretto255_sha512", "ksf": "argon2id", "memory_kib": 8192, "iterations": 1, "parallelism": 1}

def interop(*args): return subprocess.check_output([INTEROP, *args], text=True).split()
def enroll(password):
    """(server setup, registration record) of a user with this password."""
    p = subprocess.Popen([CLIENT, "register"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    print(password, file=p.stdin, flush=True)
    setup, response = interop("reg-start", p.stdout.readline().strip())
    record = p.communicate(json.dumps({"registration_response": response, **KSF}) + "\n")[0].strip()
    return setup, record
SETUP, RECORD = enroll("pw")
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
        # Organizations: acme has no OPAQUE; strict requires it, mixed offers it.
        org = body.get("org_slug") or ("strict" if body.get("tenant_id") == "t-strict" else "acme")
        if path == "/api/v1/auth/opaque/register/start":
            if org == "acme": return self.reply(404, {})
            if not body["registration_request"]: return self.reply(400, {"error": "validation_error"})
            return self.reply(200, {"opaque_session": "reg-1", **KSF,
                                    "registration_response": interop("reg-start", body["registration_request"])[1]})
        if path == "/api/v1/auth/opaque/login/start":
            return self.reply(200, {"opaque_session": body["username_or_email"], **KSF,
                                    "mode": "required" if org == "strict" else "optional",
                                    "ke2": interop("login-start", SETUP, RECORD, body["ke1"])[0]})
        if path == "/api/v1/auth/opaque/login/finish":
            if len(body["ke3"]) != 128: return self.reply(401, {})
            if body["opaque_session"] == "plain": return self.reply(200, {}, SESSION)
            return self.reply(202, {"mfa_required": True, "challenge_token": "ch-1", "available_methods": ["totp"]})
        if path == "/api/v1/auth/login" and org == "strict": return self.reply(403, {"error": "opaque_required"})
        if path == "/api/v1/auth/login":
            user = body["username_or_email"]
            if body["password"] != "pw": return self.reply(401, {})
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
        if path.startswith("/scim/") and self.headers.get("Authorization") == "Bearer axiam_scim_1":
            return self.reply(200, USER)
        if "axiam_access=ok" not in self.headers.get("Cookie", ""): return self.reply(401, {})
        if self.command != "GET" and self.headers.get("X-CSRF-Token") != "csrf-1": return self.reply(403, {})
        tenant = self.headers.get("X-Axiam-Tenant", "t-1")
        with open(sys.argv[2], "a") as log: log.write(f"tenant {tenant} {self.command} {path}\n")
        if tenant not in SLUGS: return self.reply(403, {"error": "authorization_denied"})
        if path == "/api/v1/auth/me":
            return self.reply(200, {"user": {**USER, "tenant_id": tenant, "tenant_slug": SLUGS[tenant],
                                             "principal_tenant_id": "t-1"}})
        # As AXIAM does: an admin's session has no SCIM rights outside its own tenant.
        if path.startswith("/scim/") and tenant != "t-1": return self.reply(403, {"detail": "no roles assigned"})
        if path == "/api/v1/permissions": return self.reply(200, {"items": [{"id": "p1", "action": "scim:provision"}]})
        if path == "/api/v1/scim-tokens": return self.reply(201, {"provisioning_token": "axiam_scim_1"})
        if self.command == "DELETE": return self.reply(204, {})
        if path == "/api/v1/organizations": return self.reply(200, {"items": [{"slug": "acme", "id": "o1"}, {"slug": "strict", "id": "o1"},
                                                                  {"slug": "mixed", "id": "o-gated"}]})
        if path == "/api/v1/organizations/o-gated/settings" and self.command == "PUT":
            return self.reply(400, {"message": "Uncovered users by tenant: production (2)"})
        if path.endswith("/settings"):
            if self.command == "PUT": store["scopes"] = body["sensitive_scopes_enabled"]
            return self.reply(200, {"oidc": {"sensitive_scopes_enabled": store.get("scopes", False)}})
        if path == "/api/v1/oauth2-clients/row-1": return self.reply(200, body)
        if path == "/api/v1/oauth2-clients" and self.command == "GET":
            return self.reply(200, {"items": [{"id": "row-0", "client_id": "x"}, {"id": "row-1", "client_id": "c-ss"}]})
        if path == "/api/v1/oauth2-clients": return self.reply(201, {"client_id": "c", "client_secret": "s"})
        if self.command == "POST" and path == "/api/v1/users" and tenant == "t-strict":
            sent = body.get("opaque") or {}
            if sent.get("opaque_session") != "reg-1" or not sent.get("registration_record"): return self.reply(400, {})
        store["metadata"].update(body.get("metadata") or {})
        self.reply(200, {**USER, **store})
    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = handle_any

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
  python3 "$WORK/stub.py" "$WORK/port" "$WORK/log" "$EXAMPLES" &
  STUB_PID=$!
  for _ in $(seq 50); do [[ -s "$WORK/port" ]] && break; sleep 0.1; done
  BASE="http://127.0.0.1:$(cat "$WORK/port")"
}

run() { # run <user> <stdin> <command...>: sets OUT and RC
  local user="$1" input="$2"; shift 2
  OUT="$(printf '%s' "$input" | env NO_PROXY=127.0.0.1 no_proxy=127.0.0.1 \
    AXIAM_ISSUER="$BASE" AXIAM_ADMIN_BASE_URL="$BASE" AXIAM_ADMIN_TOKEN='' \
    AXIAM_ADMIN_ORG_SLUG="${ORG-acme}" AXIAM_OPAQUE_CLIENT="$EXAMPLES/client" AXIAM_ADMIN_USER="$user" AXIAM_ADMIN_PASSWORD="${PW-pw}" \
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
grep -q ' DELETE /api/v1/users/u1$' "$WORK/log" && grep -q ' DELETE /api/v1/roles/u1$' "$WORK/log" && ok \
  || fail "the temporary SCIM user and role were not deleted"

# OPAQUE: the password itself is never sent where it is required.
start_stub
ORG=strict TENANT=t-strict run mfa $'123456\n' bash "$WORK/conformance/scripts/register-clients.sh" basic
expect 0 "conformance-user@axiam.dev is Active" "register-clients.sh basic with OPAQUE and MFA"
ORG=strict PW=wrong run plain "" "${LOGIN[@]}"; expect 1 "wrong password, or" "OPAQUE required, wrong password"
grep -q 'POST /api/v1/auth/login$' "$WORK/log" && fail "a password was sent although OPAQUE is required" || ok
# Optional: an account whose exchange fails may have no record, so its password is tried.
ORG=mixed run plain "" "${LOGIN[@]}"; expect 0 "tenant t-1" "OPAQUE optional"
grep -q 'POST /api/v1/auth/login$' "$WORK/log" && fail "OPAQUE optional: the password was sent" || ok
ORG=mixed PW=wrong run plain "" "${LOGIN[@]}"; expect 1 "login failed with HTTP 401" "OPAQUE optional, wrong password"
grep -q 'POST /api/v1/auth/login$' "$WORK/log" && ok || fail "OPAQUE optional: no fallback to the password"

# A refused settings write is reported in the server's words, before any client exists.
start_stub
ORG=mixed run plain "" bash "$WORK/conformance/scripts/register-clients.sh" basic
expect 1 "Uncovered users by tenant: production (2)" "settings write refused"
grep -q 'POST /api/v1/oauth2-clients$' "$WORK/log" && fail "clients were created after a refused settings write" || ok

# Certificates: a valid one is kept, an expired one renewed with its key, and
# AXIAM told the new thumbprint without another client being created.
CERTS="$WORK/conformance/certs"
gen() { CONFORMANCE_CERTS_DIR="$CERTS" CONFORMANCE_GATEWAY_IP=172.17.0.1 bash "$WORK/conformance/scripts/gen-certs.sh" >/dev/null; }
fp() { openssl x509 -in "$CERTS/$1.crt" -noout -fingerprint -sha256; }
CONFORMANCE_CERT_DAYS=1 gen
for c in client-mtls client-self-signed server ca; do cp "$CERTS/$c.key" "$WORK/$c.key"; fp "$c" >"$WORK/$c.fp"; done
gen
for c in client-mtls client-self-signed server; do
  [[ "$(fp $c)" != "$(cat "$WORK/$c.fp")" ]] && cmp -s "$CERTS/$c.key" "$WORK/$c.key" \
    && openssl x509 -in "$CERTS/$c.crt" -noout -checkend 2000000 >/dev/null && ok || fail "$c was not renewed with its key"
  fp "$c" >"$WORK/$c.fp"
done
[[ "$(fp ca)" = "$(cat "$WORK/ca.fp")" ]] && openssl verify -CAfile "$CERTS/ca.crt" "$CERTS/client-mtls.crt" >/dev/null 2>&1 \
  && ok || fail "the CA changed"
gen
[[ "$(fp client-self-signed)" = "$(cat "$WORK/client-self-signed.fp")" ]] && ok || fail "a valid certificate was replaced"
start_stub
export CLIENT_SELF_SIGNED_ID=c-ss
run plain "" bash "$WORK/conformance/scripts/register-clients.sh" thumbprint
unset CLIENT_SELF_SIGNED_ID
expect 0 "c-ss now accepts the renewed certificate" "thumbprint update"
grep -q 'POST /api/v1/oauth2-clients$' "$WORK/log" && fail "a renewal created clients" || ok

echo "admin_login_test: $checks passed, $fails failed"
[[ "$fails" = 0 ]]
