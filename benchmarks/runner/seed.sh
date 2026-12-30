#!/usr/bin/env bash
# seed.sh — provision a benchmark fixture (org/tenant/realm, a user, and a
# confidential client able to do client_credentials + refresh) for one target,
# then write a seed env file the runner sources:
#
#   .seed/<target>.seed.env   (BENCH_ORG_ID, BENCH_TENANT_ID, BENCH_CLIENT_ID,
#                              BENCH_CLIENT_SECRET, BENCH_USERNAME, BENCH_PASSWORD,
#                              and for axiam BENCH_MCP_CLIENT_ID/BENCH_MCP_RESOURCE
#                              and BENCH_VALIDATOR_CLIENT_ID/SECRET)
#
# `.seed/` (NOT `results/`) holds this file because it contains client secrets
# and the bench user's password — `results/` is the tree we publish/share, and
# `.seed/` is gitignored (see docs/methodology.md + `just bench-pack`).
#
# After seeding, this script runs a smoke-check section: one real request per
# scenario-critical flow, against the objects it just provisioned/verified.
# Any unexpected status prints the response body, saves it under
# results/<target>/seed-failure/, and exits non-zero — so a broken seed (e.g. a
# Keycloak client with directAccessGrantsEnabled=false) is caught here, not
# discovered as a wall of "status is 200" failures 2 hours into a k6 matrix.
# On success it touches results/<target>.seed.ok, which run-benchmark.sh
# requires before it will start the k6 matrix for that target.
#
# Usage: seed.sh <target> [base_url]
set -euo pipefail

TARGET="${1:?target (axiam|keycloak|zitadel|authentik)}"
HERE="$(cd "$(dirname "$0")" && pwd)"
RESULTS="${BENCH_RESULTS_DIR:-$HERE/../results}"
mkdir -p "$RESULTS"
SEED_DIR="${BENCH_SEED_DIR:-$HERE/../.seed}"
( umask 077; mkdir -p "$SEED_DIR" )   # P23W6-03: it holds every per-run credential
SEED_ENV="$SEED_DIR/${TARGET}.seed.env"
SEED_OK_MARKER="$RESULTS/${TARGET}.seed.ok"
SMOKE_FAIL_DIR="$RESULTS/${TARGET}/seed-failure"

BENCH_USERNAME="${BENCH_USERNAME:-benchuser}"

# Per-stack credentials (runner/bench-creds.sh): the same file `bench-up` created
# and compose consumed, so the admin/bench-user passwords seeded here are the ones
# the stack was started with. Nothing in this repository is a credential literal;
# a value already exported by the operator wins. BENCH_PASSWORD (the bench user's)
# is generated there for axiam/keycloak/zitadel and by seed_authentik for authentik.
# shellcheck source=runner/bench-creds.sh
. "$HERE/bench-creds.sh"
bench_creds_load "$TARGET"
BENCH_PASSWORD="${BENCH_PASSWORD:-}"

# Credentials a seed GENERATES (authentik's) are registered as secrets with the
# CI log scrubber when run under GitHub Actions, so a stray echo cannot leak one;
# a no-op anywhere else (bench_creds_load masks the stack file's own). Nothing in
# this script prints a credential either way.
mask_for_ci() {
  if [[ "${GITHUB_ACTIONS:-}" = "true" ]] && [[ -n "${1:-}" ]]; then
    printf '::add-mask::%s\n' "$1"
  fi
  return 0
}

# Seeding always talks plaintext to the app port; TLS is a transport concern
# exercised during the measured run, not during provisioning.
BASE="${2:-http://localhost:${BENCH_APP_PORT:-8090}}"

# D3 native mTLS: under p3-mtls, AXIAM terminates client-cert auth in-process and
# REQUIRES a verified client certificate on EVERY TLS connection — including the
# ones this script makes to bootstrap/seed/smoke-check the target. When the p3
# profile env is sourced (bench-seed does this for the native mTLS target), it
# exports BENCH_CLIENT_CERT/KEY (the same cert k6 presents via tlsAuth). Wrap
# curl transparently to present them so seeding succeeds against the mTLS
# listener. Unset otherwise (server-auth profiles) → the wrapper is not defined
# and curl behaves normally. seed.sh seeds one target per invocation, so this
# only affects the native mTLS run.
if [[ -n "${BENCH_CLIENT_CERT:-}" ]] && [[ -n "${BENCH_CLIENT_KEY:-}" ]]; then
  _CURL_MTLS=(--cert "$BENCH_CLIENT_CERT" --key "$BENCH_CLIENT_KEY")
  echo "[seed] native mTLS: presenting client cert on all requests ($BENCH_CLIENT_CERT)"
  curl() { command curl "${_CURL_MTLS[@]}" "$@"; }
fi

# A fresh seed invalidates any prior "this target is known-good" marker until
# the smoke checks pass again below.
rm -f "$SEED_OK_MARKER"

# The credentials, beyond the bench user's, that a scenario or an SDK bench needs
# in order to provision or inspect something: AXIAM's bootstrap admin (the keyspace
# and nested-authz setup, the UMA ticket cell, the revocation probes) and Keycloak's
# master-realm admin (the nested-authz setup). Written only for the target they
# belong to, so sourcing another target's seed never blanks an operator's export.
seed_env_extra_credentials() {
  case "$TARGET" in
    axiam)    printf "export BENCH_ADMIN_PASSWORD='%s'" "${BENCH_ADMIN_PASSWORD:-}" ;;
    keycloak) printf "export KC_ADMIN_PASSWORD='%s'" "${KC_ADMIN_PASSWORD:-}" ;;
    *)        printf '# (no further credentials for this target)' ;;
  esac
}

write_seed() {
  # P23W6-03: created mode 600 (umask 077, any earlier file removed first, since `>`
  # keeps an existing file's mode): it carries the bench user's, the bootstrap
  # admin's and Keycloak's admin passwords and the client secrets, and a chmod after
  # the write would leave them readable under the caller's umask in between.
  local _old_umask; _old_umask="$(umask)"
  umask 077
  rm -f "$SEED_ENV"
  cat > "$SEED_ENV" <<EOF
# Generated by seed.sh for target=$TARGET
export BENCH_TARGET=$TARGET
export BENCH_ORG_ID=${ORG_ID:-}
export BENCH_ORG_SLUG=${ORG_SLUG:-bench-org}
export BENCH_TENANT_ID=${TENANT_ID:-}
export BENCH_TENANT_SLUG=${TENANT_SLUG:-default}
export BENCH_REALM=${REALM:-bench}
export BENCH_USERNAME=$BENCH_USERNAME
export BENCH_PASSWORD='$BENCH_PASSWORD'
$(seed_env_extra_credentials)
export BENCH_CLIENT_ID=${CLIENT_ID:-bench-client}
export BENCH_CLIENT_SECRET='${CLIENT_SECRET:-}'
# AXIAM-only: the public, MCP-shaped client oauth2_code_pkce.js redeems codes as
# (see seed_axiam_mcp_client). Empty for keycloak/zitadel, and empty when the
# server refused to register it — that scenario's setup() then says so.
export BENCH_MCP_CLIENT_ID=${MCP_CLIENT_ID:-}
export BENCH_MCP_RESOURCE='${MCP_RESOURCE:-}'
# AXIAM-only: the service account grpc_admin_validate.js calls ValidateCredentials as.
export BENCH_VALIDATOR_CLIENT_ID=${VALIDATOR_CLIENT_ID:-}
export BENCH_VALIDATOR_CLIENT_SECRET='${VALIDATOR_CLIENT_SECRET:-}'
export BENCH_SUBJECT_ID=${BENCH_SUBJECT_ID:-}
export BENCH_RESOURCE_ID=${BENCH_RESOURCE_ID:-}
# Zitadel-only: token audience (project id) + a separate resource-server (API
# app) client used for token introspection. Empty for axiam/keycloak.
export BENCH_PROJECT_ID=${PROJECT_ID:-}
export BENCH_INTROSPECT_CLIENT_ID=${INTROSPECT_CLIENT_ID:-}
export BENCH_INTROSPECT_CLIENT_SECRET='${INTROSPECT_CLIENT_SECRET:-}'
# Zitadel-only (D5): the seeded human user's id + a bearer credential for the
# session API v2 (POST /v2/sessions), used by zitadel.login() in targets.js to
# perform a REAL password check instead of the old client_credentials
# fallback. Empty for axiam/keycloak, and empty for zitadel configurations
# that couldn't provision a human user (manual client-only seeding, or
# BENCH_ZITADEL_ALLOW_UNSEEDED) — targets.js falls back to client_credentials
# (tagged fallback: true) whenever either is empty.
export BENCH_ZITADEL_USER_ID=${ZITADEL_USER_ID:-}
export BENCH_ZITADEL_SESSION_PAT='${ZITADEL_SESSION_PAT:-}'
# authentik-only: the application slug (its JWKS URL is per application), the
# authentication flow oauth2_password_login drives, and the bench user's
# app-password token — a generated per-run credential that setup() redeems at
# the ROPC grant to mint a real user-subject token (see targets.js
# authentik.login() for why that grant is never the measured login). Empty for
# every other target.
export BENCH_AUTHENTIK_APP_SLUG=${AK_APP_SLUG:-}
export BENCH_AUTHENTIK_FLOW_SLUG=${AK_FLOW_SLUG:-}
export BENCH_AUTHENTIK_USER_TOKEN='${AK_USER_TOKEN:-}'
EOF
  umask "$_old_umask"
  chmod 600 "$SEED_ENV"
  echo "[seed] wrote $SEED_ENV"
}

# The PUBLIC, MCP-shaped client scenarios/oauth2_code_pkce.js redeems codes
# as (T21.2/T21.3): `token_endpoint_auth_method: none`, a port-less loopback
# redirect URI (RFC 8252 §7.3 lets the scenario present any port), and one
# RFC 8707 resource in `allowed_resources`. Called from seed_axiam, whose
# `api`/`api_checked`/`create_or_find` it uses — bash resolves those at call
# time, and seed_axiam defines them before calling this.
#
# Idempotent across re-seeds, unlike the confidential client above (which is
# POSTed afresh every seed because its secret is only readable at creation). A
# public client has no secret to lose, so FIND FIRST by name, create only if
# absent, then PUT the spec onto whichever row was found — the same "make the
# fixture true, don't assume it" rule as the user activation: a row left by an
# older seed with a different resource or redirect converges instead of being
# trusted. `token_endpoint_auth_method` is create-only (the update handler
# refuses a public/confidential switch), so it is asserted on the read-back
# instead of re-sent.
#
# SOFT on failure, deliberately unlike every other fixture here: a server that
# predates T21.2 refuses `none` outright, and failing the whole seed for it
# would take every other cell down with this one. The exports stay empty and
# oauth2_code_pkce.js's setup() fails that ONE cell, naming the cause.
seed_axiam_mcp_client() {
  MCP_CLIENT_ID=""; MCP_RESOURCE=""
  local want_resource="${BENCH_MCP_RESOURCE:-https://mcp.bench.invalid/mcp}"
  local spec db_id resp method
  # `.invalid` (RFC 2606) so the audience can never name a host anybody
  # serves; nothing fetches it — RFC 8707 resources are compared, not resolved.
  spec=$(jq -cn --arg r "$want_resource" \
    '{redirect_uris:["http://127.0.0.1/callback"],grant_types:["authorization_code"],scopes:["openid"],allowed_resources:[$r]}')
  echo "[seed/axiam] creating/updating public MCP-shaped client bench-mcp-client (none + loopback + resource $want_resource)"
  db_id=$(create_or_find /api/v1/oauth2-clients \
    "$(jq -c '. + {name:"bench-mcp-client",token_endpoint_auth_method:"none"}' <<<"$spec")" \
    name bench-mcp-client)
  if [[ -z "$db_id" ]]; then
    echo "[seed/axiam] WARN: could not create/find bench-mcp-client — oauth2_code_pkce.js will fail its setup()" >&2
    return 0
  fi
  resp=$(api_checked PUT "/api/v1/oauth2-clients/$db_id" "$spec" || true)
  method=$(jq -r '.token_endpoint_auth_method // empty' <<<"$resp" 2>/dev/null || true)
  if [[ "$method" != "none" ]]; then
    echo "[seed/axiam] WARN: bench-mcp-client ($db_id) is not a public client (token_endpoint_auth_method='$method'); delete it and re-seed — oauth2_code_pkce.js will fail its setup(). Response: $resp" >&2
    return 0
  fi
  MCP_CLIENT_ID=$(jq -r '.client_id // empty' <<<"$resp")
  # Export the STORED form: the server keeps the RFC 3986 §6.2.2-normalised
  # resource and mints exactly that string as `aud`, which the scenario's
  # setup() compares byte for byte.
  MCP_RESOURCE=$(jq -r '.allowed_resources[0] // empty' <<<"$resp")
  if [[ -z "$MCP_CLIENT_ID" ]] || [[ -z "$MCP_RESOURCE" ]]; then
    echo "[seed/axiam] WARN: bench-mcp-client read-back is incomplete — oauth2_code_pkce.js will fail its setup(). Response: $resp" >&2
    MCP_CLIENT_ID=""; MCP_RESOURCE=""
  fi
}

# The caller of UserService/ValidateCredentials (scenarios/grpc_admin_validate.js):
# the RPC answers only a service account holding `users:validate_credentials`,
# which no default role carries. So: one service account, one global role (the
# permission is checked against no resource) with exactly that permission.
# Called from seed_axiam, whose api_checked/find_id/create_or_find it uses.
# A secret is only readable when issued, so a re-seed rotates it.
seed_axiam_validator() {
  local name="bench-validator" sa_id resp role_id perm_id
  echo "[seed/axiam] creating service account $name (users:validate_credentials)"
  sa_id=$(find_id /api/v1/service-accounts name "$name")
  if [[ -z "$sa_id" ]]; then
    resp=$(api_checked POST /api/v1/service-accounts "{\"name\":\"$name\"}")
    sa_id=$(jq -r '.id // empty' <<<"$resp")
    VALIDATOR_CLIENT_ID=$(jq -r '.client_id // empty' <<<"$resp")
  else
    resp=$(api_checked POST "/api/v1/service-accounts/$sa_id/rotate-secret" '{}')
    VALIDATOR_CLIENT_ID=$(api GET "/api/v1/service-accounts/$sa_id" | jq -r '.client_id // empty')
  fi
  VALIDATOR_CLIENT_SECRET=$(jq -r '.client_secret // empty' <<<"$resp")
  mask_for_ci "$VALIDATOR_CLIENT_SECRET"
  # The response is not printed: it carries the secret.
  [[ -n "$sa_id" && -n "$VALIDATOR_CLIENT_ID" && -n "$VALIDATOR_CLIENT_SECRET" ]] || {
    echo "[seed/axiam] could not create/rotate service account $name"; exit 1; }

  role_id=$(create_or_find /api/v1/roles \
    '{"name":"bench-credential-validator","description":"Bench ValidateCredentials caller","is_global":true}' \
    name "bench-credential-validator")
  [[ -n "$role_id" ]] || { echo "[seed/axiam] could not create/find validator role"; exit 1; }
  perm_id=$(create_or_find /api/v1/permissions \
    '{"action":"users:validate_credentials","description":"Validate user credentials over gRPC"}' \
    action "users:validate_credentials")
  [[ -n "$perm_id" ]] || { echo "[seed/axiam] could not create/find users:validate_credentials"; exit 1; }
  api_checked POST "/api/v1/roles/$role_id/permissions" "{\"permission_id\":\"$perm_id\"}" >/dev/null
  api_checked POST "/api/v1/roles/$role_id/service-accounts" "{\"service_account_id\":\"$sa_id\"}" >/dev/null
}

# Read one cookie value out of a curl Netscape cookie jar. Field 6 is the name,
# field 7 the value; the last match wins so a rotated cookie shadows the one it
# replaced.
jar_cookie() {
  awk -F'\t' -v n="$2" '$6==n{v=$7} END{if(v!="")print v}' "$1"
}

# Read one claim out of a JWT payload WITHOUT verifying it. This is only ever
# used to learn ids the server already told us (org_id) so the seed env can
# carry them; the server re-derives and re-verifies everything on its own, so
# an unverified read here grants no trust.
#
# The payload is base64url with no padding, which `jq -R '@base64d'` and
# `base64 -d` both reject as-is — hence the alphabet swap and re-padding.
jwt_claim() {
  local payload="${1#*.}"; payload="${payload%%.*}"
  [[ -n "$payload" ]] || return 0
  payload="${payload//-/+}"; payload="${payload//_//}"
  case $(( ${#payload} % 4 )) in
    2) payload="${payload}==" ;;
    3) payload="${payload}=" ;;
  esac
  printf '%s' "$payload" | base64 -d 2>/dev/null | jq -r --arg k "$2" '.[$k] // empty' 2>/dev/null
}

# ---------------------------------------------------------------------------
# AXIAM seeding notes (post-1.0.0-alpha):
#   * Bootstrap (POST /api/v1/admin/bootstrap) now creates the org + default
#     tenant + admin itself — it no longer accepts pre-made org_id/tenant_id.
#     It is fail-closed: it always needs the one-time setup_token from the
#     first-boot log (read via scripts/first-boot-token.sh); the bench compose's
#     AXIAM_BOOTSTRAP_ADMIN_EMAIL=admin@bench.dev only restricts the email. It is
#     one-shot (a second call is refused, which we handle).
#   * Login delivers tokens ONLY via Set-Cookie (axiam_access/axiam_csrf/…), so
#     we drive the admin session through a curl cookie jar rather than a Bearer
#     header, and every non-GET under /api/v1 must echo the axiam_csrf cookie in
#     an X-CSRF-Token header (double-submit).
#   * The gRPC/REST authz scenarios need a real (allowed=true) decision, so we
#     seed a resource + a role holding a "read" permission grant, assigned to the
#     bench user scoped to that resource, and export BENCH_RESOURCE_ID /
#     BENCH_SUBJECT_ID for the scenarios and SDK benches.
seed_axiam() {
  command -v jq >/dev/null || { echo "[seed/axiam] jq is required (see README prerequisites)"; exit 1; }
  JAR="$(mktemp)"; trap 'rm -f "$JAR"' RETURN
  local ADMIN_EMAIL="${BENCH_ADMIN_EMAIL:-admin@bench.dev}"
  local ADMIN_PW="${BENCH_ADMIN_PASSWORD:?no admin password: run just target=axiam bench-up first (it generates one), or export BENCH_ADMIN_PASSWORD}"
  # Login requires org context (a tenant slug is only unique within an org), so we
  # pin a deterministic org slug and pass it explicitly — this also survives a
  # re-seed (bootstrap 409) where we can't read it back from the response.
  TENANT_SLUG=default
  ORG_SLUG=bench-org

  # Authenticated JSON call against /api/v1 with the admin cookie jar + CSRF
  # double-submit. Usage: api METHOD PATH [JSON-BODY]. Prints the response body
  # (caller decides whether/how to check it — used where the caller already
  # tolerates an empty/absent result via create_or_find's own status handling).
  api() {
    local method="$1" path="$2" data="${3:-}" csrf
    csrf="$(awk -F'\t' '$6=="axiam_csrf"{v=$7} END{print v}' "$JAR")"
    if [[ -n "$data" ]]; then
      curl -sSk -b "$JAR" -c "$JAR" -X "$method" "$BASE$path" \
        -H "Content-Type: application/json" -H "X-CSRF-Token: $csrf" -d "$data"
    else
      curl -sSk -b "$JAR" -c "$JAR" -X "$method" "$BASE$path" -H "X-CSRF-Token: $csrf"
    fi
  }
  # Like api(), but asserts the HTTP status is 2xx or 409 (already-exists,
  # idempotent), printing the body and exiting non-zero on anything else. Used
  # for provisioning calls with no create-or-find fallback (grants), where a
  # silently swallowed failure (the old `|| true`) would seed a fixture that
  # LOOKS complete but has no actual grant.
  api_checked() {  # METHOD PATH JSON
    local method="$1" path="$2" data="$3" resp code body csrf
    csrf="$(awk -F'\t' '$6=="axiam_csrf"{v=$7} END{print v}' "$JAR")"
    resp=$(curl -sSk -b "$JAR" -c "$JAR" -X "$method" "$BASE$path" \
      -H "Content-Type: application/json" -H "X-CSRF-Token: $csrf" -d "$data" \
      -w $'\n%{http_code}')
    code="${resp##*$'\n'}"; body="${resp%$'\n'*}"
    case "$code" in
      2??|409) printf '%s' "$body" ;;
      *) echo "[seed/axiam] $method $path -> HTTP $code: $body" >&2; exit 1 ;;
    esac
  }
  # Find the row whose FIELD == VALUE and print its id (empty if absent).
  # `.. | objects` walks any response wrapper (bare array, {data:[…]},
  # {items:[…]}).
  #
  # This MUST page. AXIAM list endpoints are paginated
  # (`{items,total,offset,limit}`; default limit 50, server-clamped to 200) and
  # every tenant is back-filled with the ~100 built-in registry permissions, so
  # the bench "read" permission lands at offset 100 — invisible to a single
  # unparameterised GET. That was the "could not create/find bench permission"
  # failure on all three axiam cells. Paging rather than one limit=200 request
  # keeps this correct as the registry grows past the clamp.
  find_id() {  # PATH MATCH_FIELD MATCH_VALUE
    local path="$1" field="$2" val="$3" id sep page n off=0
    case "$path" in *\?*) sep='&' ;; *) sep='?' ;; esac
    while :; do
      page=$(api GET "${path}${sep}offset=${off}&limit=200")
      id=$(printf '%s' "$page" | jq -r --arg f "$field" --arg v "$val" \
        '[.. | objects | select(.[$f]==$v) | .id] | first // empty' 2>/dev/null || true)
      if [[ -n "$id" ]]; then break; fi
      # A short (or unrecognised) page is the last one.
      n=$(printf '%s' "$page" \
        | jq -r 'if type=="array" then length elif (.items|type)=="array" then (.items|length) elif (.data|type)=="array" then (.data|length) else 0 end' \
          2>/dev/null || echo 0)
      [[ "${n:-0}" -ge 200 ]] || break
      off=$(( off + 200 ))
    done
    printf '%s' "$id"
  }
  # Reuse the existing fixture, or create it. FIND FIRST, create second —
  # create-first is only idempotent for entities the server constrains as
  # unique, and /api/v1/resources does NOT constrain `name`: a re-seed POSTed a
  # SECOND "bench-resource", got 201, and exported its id as BENCH_RESOURCE_ID
  # while the role grant stayed bound to the first — so the post-seed authz
  # smoke check failed with {"allowed":false,"reason":"no applicable roles for
  # this resource"}. Finding first makes the fixture stable across re-seeds for
  # every entity regardless of which ones the server happens to dedupe.
  #
  # The create half goes through api_checked so a genuine error (403 from a
  # missing admin grant, 500) prints its status+body instead of degrading into
  # the caller's vague "could not create/find" — note api_checked's `exit 1`
  # only leaves this command substitution's subshell, so the caller's own
  # emptiness check is still what aborts the seed.
  create_or_find() {  # PATH CREATE_JSON MATCH_FIELD MATCH_VALUE
    local path="$1" cjson="$2" field="$3" val="$4" id
    id=$(find_id "$path" "$field" "$val")
    if [[ -n "$id" ]]; then echo "$id"; return 0; fi
    id=$(api_checked POST "$path" "$cjson" | jq -r '.id // empty' 2>/dev/null || true)
    # A 409 here means someone else won the race — re-read rather than fail.
    if [[ -z "$id" ]]; then id=$(find_id "$path" "$field" "$val"); fi
    echo "$id"
  }

  echo "[seed/axiam] bootstrapping org + default tenant + admin (gated by the first-boot setup token)"
  # `opaque_mode` is what makes the two opaque_* cells measurable. It defaults
  # to `disabled` per tenant, and a disabled tenant answers 404 on every
  # /api/v1/auth/opaque/* route, so without this the cells fail every pass
  # against a 200 expectation.
  #
  # `optional`, never `required`: under `required` the server refuses a
  # password-only account, which would take oauth2_password_login.js and every
  # scenario that mints a user token down with it. Under `optional` the
  # password paths are untouched and the OPAQUE routes additionally answer.
  #
  # The bench USER deliberately gets no OPAQUE enrolment, and does not need
  # one: `/auth/opaque/login/start` answers 200 for any syntactically valid
  # request — including one naming a user with no record — via the decoy
  # exchange, which is built to cost what a real one costs. That is the
  # property `opaque_login_start.js` measures against, and it is an
  # anti-enumeration guarantee, so a run that ever saw the two diverge would
  # have found a bug rather than a bad fixture. The bootstrap ADMIN is enrolled
  # for real, by the server running both halves of the registration (it already
  # holds the plaintext password at this one endpoint) — that is a one-off cost
  # paid here, outside every measured window.
  #
  # Requires AXIAM__AUTH__OPAQUE_SESSION_KEY and AXIAM__AUTH__OPAQUE_SETUP_KEY
  # on the container, or bootstrap rejects the request rather than producing a
  # deployment whose only admin cannot authenticate. `just bench-up` sets both.
  local boot code body setup_token="${BENCH_SETUP_TOKEN:-}"
  local opaque_mode="${BENCH_OPAQUE_MODE:-optional}"
  # SA-01: the setup token is always required; AXIAM_BOOTSTRAP_ADMIN_EMAIL only
  # restricts the email. The first bootstrap consumes the token, so a re-seed
  # against a persisted `surrealdb-data` volume would be refused 403 by the
  # gate (it runs before the server looks at whether an admin exists) and could
  # never reach the 409 branch below. So probe first, as
  # scripts/e2e-bootstrap.sh does: if the admin already signs in at
  # organization level, the bootstrap has happened and the 409 path applies
  # without calling /admin/bootstrap at all. Only otherwise read the token from
  # the first-boot log (the one extraction helper) unless pre-supplied.
  local probe
  probe=$(curl -sSk -o /dev/null -w '%{http_code}' -X POST "$BASE/api/v1/auth/login" \
    -H "Content-Type: application/json" \
    -d "{\"org_slug\":\"$ORG_SLUG\",\"username_or_email\":\"admin\",\"password\":\"$ADMIN_PW\"}") || probe="000"
  if [[ "$probe" = "200" ]]; then
    code=409; body=""
  else
    if [[ -z "$setup_token" ]]; then
      setup_token=$("$(dirname "${BASH_SOURCE[0]}")/../../scripts/first-boot-token.sh" \
        "${BENCH_AXIAM_CONTAINER:-bench-axiam-server}" 2>/dev/null) || setup_token=""
    fi
    boot=$(curl -sSk -o - -w $'\n%{http_code}' -c "$JAR" -X POST "$BASE/api/v1/admin/bootstrap" \
      -H "Content-Type: application/json" \
      -d "{\"organization_name\":\"Bench Org\",\"organization_slug\":\"$ORG_SLUG\",\"tenant_name\":\"Bench Tenant\",\"tenant_slug\":\"$TENANT_SLUG\",\"email\":\"$ADMIN_EMAIL\",\"username\":\"admin\",\"password\":\"$ADMIN_PW\",\"opaque_mode\":\"$opaque_mode\",\"setup_token\":\"$setup_token\"}")
    code="${boot##*$'\n'}"; body="${boot%$'\n'*}"
  fi
  case "$code" in
    201)
      ORG_ID=$(echo "$body" | jq -r '.organization_id // empty')
      ORG_SLUG=$(echo "$body" | jq -r '.organization_slug // "bench-org"')
      TENANT_ID=$(echo "$body" | jq -r '.tenant_id // empty')
      TENANT_SLUG=$(echo "$body" | jq -r '.tenant_slug // "default"')
      ;;
    409)
      # Reached from the sign-in probe above (the usual re-seed), or from a
      # bootstrap that lost a concurrent race and was answered 409.
      echo "[seed/axiam] already bootstrapped — recovering tenant via admin login"
      # The bootstrap admin does NOT live in a tenant this script names. Both
      # `tenant_name` and `tenant_slug` in the request above are accepted and
      # then IGNORED (crates/axiam-api-rest/src/handlers/bootstrap.rs): the
      # admin is created in the organization's own reserved scope, whose slug
      # is `organization`, and the 201 response reports that back so the 201
      # path never noticed.
      #
      # On the 409 path there is no response to read it from, and the
      # pre-bootstrap placeholder `default` used to survive into the login
      # below — which then named a tenant that does not exist and came back
      # `authentication_failed / invalid credentials`: a wrong-password-shaped
      # error for a correct password. That aborted every re-seed against a
      # persisted `surrealdb-data` volume (i.e. the second and every later run
      # on one machine), and `bench-dry-run` reported it as a FAIL that "would
      # break the real matrix".
      #
      # Naming NO tenant — an empty `tenant_slug`, which `LoginRequest` reads
      # as naming none — signs in at organization level, against exactly that
      # reserved scope. Correct on both paths, needs no extra lookup, and the
      # real slug comes back in the login response (recovered just below).
      TENANT_SLUG=""
      ;;
    *)
      echo "[seed/axiam] bootstrap failed (HTTP $code): $body"
      echo "  hint: bootstrap needs the one-time setup token from the server's first-boot"
      echo "        log (BENCH_SETUP_TOKEN, or container \${BENCH_AXIAM_CONTAINER:-bench-axiam-server}),"
      echo "        and AXIAM_BOOTSTRAP_ADMIN_EMAIL, if set, must equal $ADMIN_EMAIL."
      exit 1 ;;
  esac

  echo "[seed/axiam] logging in as admin (cookie session)"
  local login_body
  login_body=$(curl -sSk -c "$JAR" -X POST "$BASE/api/v1/auth/login" -H "Content-Type: application/json" \
    -d "{\"org_slug\":\"$ORG_SLUG\",\"tenant_slug\":\"$TENANT_SLUG\",\"username_or_email\":\"admin\",\"password\":\"$ADMIN_PW\"}")
  if ! awk -F'\t' '$6=="axiam_access"{f=1} END{exit !f}' "$JAR"; then
    echo "[seed/axiam] admin login failed (no session cookie): $login_body"; exit 1
  fi
  # Recover the organization tenant's real slug on the 409 path (see above).
  # `LoginUserInfo.tenant_slug` is resolved server-side from the caller's own
  # tenant_id and never from request input, so it is authoritative — and it is
  # what every later login here and every k6 scenario (BENCH_TENANT_SLUG) has
  # to use, including the bench USER login smoke check further down.
  if [[ -z "${TENANT_SLUG:-}" ]]; then
    TENANT_SLUG=$(echo "$login_body" | jq -r '.user.tenant_slug // empty')
    [[ -n "$TENANT_SLUG" ]] || TENANT_SLUG=$(api GET /api/v1/auth/me | jq -r '.tenant_slug // empty')
    [[ -n "$TENANT_SLUG" ]] || { echo "[seed/axiam] could not determine tenant_slug after admin login"; exit 1; }
    echo "[seed/axiam] recovered tenant slug: $TENANT_SLUG"
  fi
  # Recover ids we may not have on a re-seed (bootstrap 409).
  [[ -z "${TENANT_ID:-}" ]] && TENANT_ID=$(echo "$login_body" | jq -r '.user.tenant_id // empty')
  [[ -z "${TENANT_ID:-}" ]] && TENANT_ID=$(api GET /api/v1/auth/me | jq -r '.tenant_id // empty')
  [[ -z "${TENANT_ID:-}" ]] && { echo "[seed/axiam] could not determine tenant_id"; exit 1; }
  # N4: recover the org UUID on a re-seed (bootstrap answered 409, so the
  # BootstrapResponse that normally carries `organization_id` never arrived).
  #
  # This probed `GET /api/v1/auth/me` for `.org_id // .organization_id`, which
  # can NEVER succeed: that endpoint returns `LoginUserInfo`
  # (crates/axiam-api-rest/src/handlers/auth.rs), whose org-shaped field is
  # `org_slug` — deliberately, since 26-05/D-14 exposes the *slug* for tenant
  # restoration and nothing exposes the raw org UUID there. So every re-seed
  # silently wrote `BENCH_ORG_ID=` and the whole matrix ran with it empty. That
  # is what broke the `token_refresh` cell (see lib/auth.js `axiamRefreshOp`).
  #
  # The access token itself carries the claim (`org_id`, crates/axiam-auth/src/
  # token.rs), and we already hold a freshly-minted one in the cookie jar, so
  # read it from there — no extra endpoint, no extra request, and it works
  # identically on the 201 and 409 paths.
  if [[ -z "${ORG_ID:-}" ]]; then
    ORG_ID=$(jwt_claim "$(jar_cookie "$JAR" axiam_access)" org_id)
  fi
  [[ -z "${ORG_ID:-}" ]] && {
    echo "[seed/axiam] could not determine org_id (no organization_id from bootstrap and no org_id claim in the access token)"; exit 1; }

  # --- Account lockout: neutralize the POLICY, not just the deployment default -
  # The bench compose sets AXIAM__AUTH__MAX_FAILED_LOGIN_ATTEMPTS=1000000, and
  # that used to be the whole story. It no longer is: the lockout threshold is a
  # per-organization / per-tenant POLICY resolved through
  # `axiam_core::models::settings::effective_settings`, and the login and gRPC
  # credential paths take a `LockoutPolicy` rather than an `AuthConfig`
  # (crates/axiam-auth/src/lockout.rs). The deployment-wide config value is only
  # the FALLBACK for a check that cannot resolve a tenant — the bench org's own
  # settings row still carries the shipped default of 5, so the env var never
  # reached the code that locks the account and the neutralization was a no-op.
  #
  # What that cost, concretely: `scenarios/grpc_admin_validate.js` used to drive
  # ValidateCredentials with a deliberately WRONG password thousands of times
  # (it sends the right one now), so the seeded user locked ~5 iterations in, and every cell after it that logs
  # in as the user (loginSession / mintUserToken) fails 401 "invalid
  # credentials" in ~3ms — the lockout short-circuit, ahead of Argon2id. In the
  # beta06 dry run that was five FAIL cells (oauth2_password_login,
  # token_refresh, uma_ticket_grant, userinfo, userinfo_grpc) with a healthy
  # server and a correct password, which reads as a broken seed.
  #
  # PUT /organizations/{id}/settings is a FULL replacement (`SetOrgSettings`,
  # every field required) while the GET answers the grouped `SecuritySettings`
  # shape (lockout/password/mfa/token/email/certificate/notification/opaque/
  # privacy). So read the current settings and flatten every object-valued group
  # into the flat body rather than hand-writing one: that preserves the fields
  # this seed already set (notably `opaque_mode`, without which both opaque_*
  # cells 404) and keeps working when a new settings group is added upstream.
  #
  # Accrual itself is untouched — the D-06 counter still increments on every
  # failed check, it simply never reaches a ceiling within a run. An operator who
  # exports BENCH_MAX_FAILED_LOGIN_ATTEMPTS can put a real threshold back for a
  # deliberate `rl=prod`-style sensitivity pass.
  local max_failed="${BENCH_MAX_FAILED_LOGIN_ATTEMPTS:-1000000}"
  echo "[seed/axiam] neutralizing the org lockout policy (max_failed_login_attempts=$max_failed)"
  local org_settings put_body new_max
  org_settings=$(api GET "/api/v1/organizations/$ORG_ID/settings")
  put_body=$(printf '%s' "$org_settings" | jq -c --argjson n "$max_failed" \
    '([to_entries[] | select(.value | type == "object") | .value] | add)
     | .max_failed_login_attempts = $n' 2>/dev/null || true)
  [[ -n "$put_body" ]] && [[ "$put_body" != "null" ]] || {
    echo "[seed/axiam] could not read org security settings: $org_settings"; exit 1; }
  new_max=$(api_checked PUT "/api/v1/organizations/$ORG_ID/settings" "$put_body" \
    | jq -r '.lockout.max_failed_login_attempts // empty')
  [[ "$new_max" = "$max_failed" ]] || {
    echo "[seed/axiam] org lockout policy is max_failed_login_attempts='$new_max', expected '$max_failed'"; exit 1; }

  echo "[seed/axiam] creating benchmark user"
  USER_ID=$(create_or_find /api/v1/users \
    "{\"username\":\"$BENCH_USERNAME\",\"email\":\"bench@bench.dev\",\"password\":\"$BENCH_PASSWORD\"}" \
    username "$BENCH_USERNAME")
  [[ -n "$USER_ID" ]] || { echo "[seed/axiam] could not create/find bench user"; exit 1; }

  # POST /api/v1/users creates the account as `PendingVerification`, and AXIAM
  # only lets such an account log in during the email-verification grace period
  # (`email_verification_grace_period_hours`, default 24 — see
  # AuthService::check_user_status). So a seed is NOT time-stable: the first run
  # passes, and any re-seed that FINDS the day-old user (create_or_find) leaves
  # it pending, after which /api/v1/auth/login answers
  #   {"error":"authentication_failed","message":"account is pending verification"}
  # and the user-login smoke check aborts the whole matrix. Activate explicitly,
  # unconditionally (same reasoning as the Keycloak PUT below): PUT is a partial
  # update, so `status` is the only field this touches, and `users:update` on
  # another user is an admin-only path, which the bootstrap admin holds.
  # runner/bulk-seed.py already does the equivalent (`status = 'Active'`) in SQL.
  echo "[seed/axiam] activating bench user (created PendingVerification)"
  local user_status
  user_status=$(api_checked PUT "/api/v1/users/$USER_ID" '{"status":"Active"}' \
    | jq -r '.status // empty')
  [[ "$user_status" = "Active" ]] || {
    echo "[seed/axiam] bench user '$BENCH_USERNAME' is '$user_status', expected 'Active'"; exit 1; }

  # Same "make the fixture true, don't assume it" reasoning as the activation
  # above, for the other latch that survives a re-seed: `locked_until`. Failed
  # credential checks accrue a lockout (D-06, crates/axiam-auth/src/lockout.rs)
  # escalating to an hour, `create_or_find` leaves an existing user's lock
  # untouched, and `PUT /api/v1/users/<id>` cannot clear it — UpdateUserRequest
  # carries only username/email/status/metadata. So a bench-up onto a volume
  # that was NOT wiped by `bench-down -v` inherits the lock, and every smoke
  # check and login-based cell fails "invalid credentials" with a healthy
  # server and a correct password. `POST /users/<id>/unlock` is the only way
  # out, and it is idempotent on an unlocked user.
  #
  # With the org lockout policy neutralized just above no new lock should form,
  # but this also recovers a volume that was locked BEFORE that step existed —
  # which is exactly how this was found. It must stay AFTER the policy PUT:
  # unlocking first and then leaving the threshold at 5 just re-locks.
  echo "[seed/axiam] clearing any inherited lockout on the bench user"
  local locked
  locked=$(api_checked POST "/api/v1/users/$USER_ID/unlock" '{}' | jq -r '.is_locked // empty')
  [[ "$locked" != "true" ]] || {
    echo "[seed/axiam] bench user '$BENCH_USERNAME' is still locked after unlock"; exit 1; }

  echo "[seed/axiam] creating benchmark resource"
  RESOURCE_ID=$(create_or_find /api/v1/resources \
    '{"name":"bench-resource","resource_type":"bench"}' name "bench-resource")
  [[ -n "$RESOURCE_ID" ]] || { echo "[seed/axiam] could not create/find bench resource"; exit 1; }

  echo "[seed/axiam] creating role + read permission"
  ROLE_ID=$(create_or_find /api/v1/roles \
    '{"name":"bench-reader","description":"Bench read role","is_global":false}' name "bench-reader")
  [[ -n "$ROLE_ID" ]] || { echo "[seed/axiam] could not create/find bench role"; exit 1; }
  PERM_ID=$(create_or_find /api/v1/permissions \
    '{"action":"read","description":"Bench read permission"}' action "read")
  [[ -n "$PERM_ID" ]] || { echo "[seed/axiam] could not create/find bench permission"; exit 1; }

  echo "[seed/axiam] granting read permission to role (idempotent)"
  api_checked POST "/api/v1/roles/$ROLE_ID/permissions" "{\"permission_id\":\"$PERM_ID\"}" >/dev/null

  echo "[seed/axiam] assigning role to bench user (scoped to resource)"
  api_checked POST "/api/v1/roles/$ROLE_ID/users" \
    "{\"user_id\":\"$USER_ID\",\"resource_id\":\"$RESOURCE_ID\"}" >/dev/null

  # scim_provisioning.js needs a principal holding `scim:provision`.
  #
  # This is an RBAC grant on the bench USER, not a scope on the bench client,
  # and that distinction is the whole reason the scenario could not run before.
  # `axiam-scim`'s `require_scim_provision` calls
  # `RequirePermission::new("scim:provision", Uuid::nil()).check(...)` — an
  # RBAC permission check against the token's subject, NOT an OAuth2 scope
  # check. Adding "scim:provision" to the client's `scopes` list would
  # therefore have changed nothing: the scope would ride on the token and the
  # check would still deny.
  #
  # It is also not the client's client_credentials token: the SCIM principal
  # here is a tenant user (docs/api/scim-provisioning.md), and the scenario
  # mints a user token accordingly.
  #
  # The role is GLOBAL and the assignment carries no `resource_id`, because
  # the permission is checked against `Uuid::nil()` (no resource). A
  # resource-scoped grant like bench-reader's above would not satisfy it.
  echo "[seed/axiam] creating global scim:provision role for the bench user"
  local SCIM_ROLE_ID SCIM_PERM_ID
  SCIM_ROLE_ID=$(create_or_find /api/v1/roles \
    '{"name":"bench-scim","description":"Bench SCIM provisioning role","is_global":true}' \
    name "bench-scim")
  [[ -n "$SCIM_ROLE_ID" ]] || { echo "[seed/axiam] could not create/find bench scim role"; exit 1; }
  SCIM_PERM_ID=$(create_or_find /api/v1/permissions \
    '{"action":"scim:provision","description":"SCIM 2.0 provisioning (B4)"}' \
    action "scim:provision")
  [[ -n "$SCIM_PERM_ID" ]] || { echo "[seed/axiam] could not create/find scim:provision permission"; exit 1; }
  api_checked POST "/api/v1/roles/$SCIM_ROLE_ID/permissions" \
    "{\"permission_id\":\"$SCIM_PERM_ID\"}" >/dev/null
  api_checked POST "/api/v1/roles/$SCIM_ROLE_ID/users" \
    "{\"user_id\":\"$USER_ID\"}" >/dev/null

  echo "[seed/axiam] creating confidential oauth2 client (client_credentials+refresh+device_code+token-exchange)"
  local CLIENT_RESP
  # R5.2: 'uma_protection' alongside 'openid' so uma2_perm.js / uma_ticket_grant.js
  # can mint a Protection API Token (X2's ProtectionApiToken extractor requires
  # the scope on the token, not just on the client — see those scenarios'
  # mintPat()). Scopes have no server-side allow-list (unlike grant_types,
  # which does), so widening that list is safe and does not need a matching
  # KNOWN_SCOPES change.
  #
  # grant_types carries the device-code and token-exchange URNs because the
  # server checks REGISTRATION, not just the request: device_service.rs's
  # `exchange`/device path answers
  #   400 {"error":"unauthorized_client",
  #        "error_description":"client is not registered for the device
  #                             authorization grant"}
  # and token_exchange.rs's `exchange()` has the same UnauthorizedClient guard.
  # Omitting them made device_authorization, device_flow_poll and
  # token_exchange fail 100% while looking like target bugs.
  #
  # This was blocked and is no longer: `KNOWN_GRANT_TYPES`
  # (crates/axiam-api-rest/src/handlers/oauth2_clients.rs) used to be exactly
  # ["authorization_code","client_credentials","refresh_token"], so REST-only
  # provisioning could not register these. It now also carries
  # DEVICE_CODE_GRANT_TYPE, the "device_code" alias and
  # TOKEN_EXCHANGE_GRANT_TYPE. The header comment in scenarios/token_exchange.js
  # still describes the old allow-list and the "expected 100% failure" it
  # implied — that note is stale as of this change; the cell is expected green.
  #
  # Both spellings of the device grant are sent because the server accepts
  # either (`g == DEVICE_CODE_GRANT_TYPE || g == "device_code"`) and registering
  # both keeps the fixture working whichever one a future check standardises on.
  CLIENT_RESP=$(api POST /api/v1/oauth2-clients \
    '{"name":"bench-client","redirect_uris":["http://localhost/cb"],"grant_types":["client_credentials","refresh_token","authorization_code","urn:ietf:params:oauth:grant-type:device_code","device_code","urn:ietf:params:oauth:grant-type:token-exchange"],"scopes":["openid","uma_protection"]}')
  CLIENT_ID=$(echo "$CLIENT_RESP" | jq -r '.client_id // empty')
  CLIENT_SECRET=$(echo "$CLIENT_RESP" | jq -r '.client_secret // empty')
  if [[ -z "$CLIENT_ID" ]] || [[ -z "$CLIENT_SECRET" ]]; then
    echo "[seed/axiam] client creation failed: $CLIENT_RESP"; exit 1
  fi

  seed_axiam_mcp_client
  seed_axiam_validator

  # Export the authz fixtures the scenarios/SDK benches need.
  BENCH_SUBJECT_ID="$USER_ID"
  BENCH_RESOURCE_ID="$RESOURCE_ID"
  write_seed
}

# ---------------------------------------------------------------------------
seed_keycloak() {
  command -v jq >/dev/null || { echo "[seed/keycloak] jq is required (see README prerequisites)"; exit 1; }
  REALM="${REALM:-bench}"
  local ADMIN="${KC_ADMIN:-admin}" PW="${KC_ADMIN_PASSWORD:?no Keycloak admin password: run just target=keycloak bench-up first (it generates one), or export KC_ADMIN_PASSWORD}"
  echo "[seed/keycloak] obtaining admin token"
  local AT
  AT=$(curl -sf -X POST "$BASE/realms/master/protocol/openid-connect/token" \
    -d "grant_type=password&client_id=admin-cli&username=$ADMIN&password=$PW" \
    | sed -n 's/.*"access_token":"\([^"]*\)".*/\1/p')
  [[ -z "$AT" ]] && { echo "[seed/keycloak] admin token failed"; exit 1; }
  local H="Authorization: Bearer $AT"

  # POST helper: check status, treat 409 (already exists) as OK, otherwise
  # print the response body and fail closed. Usage: kc_post PATH JSON
  kc_post() {
    local path="$1" data="$2" resp code body
    resp=$(curl -sS -X POST "$BASE$path" -H "$H" -H "Content-Type: application/json" \
      -d "$data" -w $'\n%{http_code}')
    code="${resp##*$'\n'}"; body="${resp%$'\n'*}"
    case "$code" in
      201|204|409) return 0 ;;
      *) echo "[seed/keycloak] POST $path -> HTTP $code: $body" >&2; exit 1 ;;
    esac
  }
  # GET helper: prints the body, fails closed on non-200.
  kc_get() {
    local path="$1" resp code body
    resp=$(curl -sS "$BASE$path" -H "$H" -w $'\n%{http_code}')
    code="${resp##*$'\n'}"; body="${resp%$'\n'*}"
    if [[ "$code" != "200" ]]; then
      echo "[seed/keycloak] GET $path -> HTTP $code: $body" >&2
      exit 1
    fi
    printf '%s' "$body"
  }

  echo "[seed/keycloak] creating realm $REALM"
  kc_post "/admin/realms" "{\"realm\":\"$REALM\",\"enabled\":true}"

  echo "[seed/keycloak] creating confidential client"
  CLIENT_ID="bench-client"
  kc_post "/admin/realms/$REALM/clients" \
    "{\"clientId\":\"$CLIENT_ID\",\"enabled\":true,\"publicClient\":false,\"serviceAccountsEnabled\":true,\"directAccessGrantsEnabled\":true,\"standardFlowEnabled\":true,\"redirectUris\":[\"http://localhost/cb\"]}"

  local CID
  CID=$(kc_get "/admin/realms/$REALM/clients?clientId=$CLIENT_ID" | jq -r '.[0].id // empty')
  [[ -n "$CID" ]] || { echo "[seed/keycloak] could not find created client '$CLIENT_ID'"; exit 1; }

  # VERIFY the client actually has the attributes ROPC/service-account benches
  # depend on — an object *existing* (409 on re-seed) is not proof it is
  # *configured* correctly. This is the presumed cause of the 100% ROPC
  # failures: a stale client from a previous seed with direct-access grants off.
  local client_json direct_grants svc_accounts
  client_json=$(kc_get "/admin/realms/$REALM/clients/$CID")
  direct_grants=$(echo "$client_json" | jq -r '.directAccessGrantsEnabled')
  svc_accounts=$(echo "$client_json" | jq -r '.serviceAccountsEnabled')
  if [[ "$direct_grants" != "true" ]]; then
    echo "[seed/keycloak] client '$CLIENT_ID' has directAccessGrantsEnabled=$direct_grants (must be true for ROPC/login) — fix it in the admin console or delete the client and re-seed" >&2
    exit 1
  fi
  if [[ "$svc_accounts" != "true" ]]; then
    echo "[seed/keycloak] client '$CLIENT_ID' has serviceAccountsEnabled=$svc_accounts (must be true for client_credentials) — fix it in the admin console or delete the client and re-seed" >&2
    exit 1
  fi

  CLIENT_SECRET=$(kc_get "/admin/realms/$REALM/clients/$CID/client-secret" | jq -r '.value // empty')
  [[ -n "$CLIENT_SECRET" ]] || { echo "[seed/keycloak] could not read client secret for '$CLIENT_ID'"; exit 1; }

  echo "[seed/keycloak] creating benchmark user"
  # firstName/lastName + requiredActions:[] are REQUIRED for a loginable account.
  # Keycloak 24+ ships the declarative user profile enabled, with firstName and
  # lastName marked required. A user created without them gets the VERIFY_PROFILE
  # required action attached on first login — which the non-interactive ROPC grant
  # cannot satisfy, so it fails 400 invalid_grant "Account is not fully set up".
  # Setting them here (and clearing requiredActions) keeps the account fully set up.
  kc_post "/admin/realms/$REALM/users" \
    "{\"username\":\"$BENCH_USERNAME\",\"enabled\":true,\"email\":\"bench@bench.dev\",\"emailVerified\":true,\"firstName\":\"Bench\",\"lastName\":\"User\",\"requiredActions\":[],\"credentials\":[{\"type\":\"password\",\"value\":\"$BENCH_PASSWORD\",\"temporary\":false}]}"

  local KC_USER_ID
  KC_USER_ID=$(kc_get "/admin/realms/$REALM/users?username=$BENCH_USERNAME&exact=true" | jq -r '.[0].id // empty')
  [[ -n "$KC_USER_ID" ]] || { echo "[seed/keycloak] could not find created user '$BENCH_USERNAME'"; exit 1; }

  # Idempotency: kc_post treats 409 (already-exists) as OK and does NOT update, so
  # a user left over from an earlier seed keeps its old, possibly-incomplete state
  # (missing names, a lingering VERIFY_PROFILE action). PUT the corrected state
  # unconditionally so a re-seed always yields a fully-set-up, loginable account.
  local put_resp put_code
  put_resp=$(curl -sS -X PUT "$BASE/admin/realms/$REALM/users/$KC_USER_ID" -H "$H" \
    -H "Content-Type: application/json" \
    -d "{\"enabled\":true,\"email\":\"bench@bench.dev\",\"emailVerified\":true,\"firstName\":\"Bench\",\"lastName\":\"User\",\"requiredActions\":[]}" \
    -w $'\n%{http_code}')
  put_code="${put_resp##*$'\n'}"
  case "$put_code" in
    204) ;;
    *) echo "[seed/keycloak] PUT user $BENCH_USERNAME -> HTTP $put_code: ${put_resp%$'\n'*}" >&2; exit 1 ;;
  esac

  # VERIFY the user is enabled and actually has a password credential set — a
  # re-seed (409) with a pre-existing disabled user or a wiped credential is
  # the other presumed cause of the 100% ROPC failures.
  local user_json enabled has_pw_cred
  user_json=$(kc_get "/admin/realms/$REALM/users/$KC_USER_ID")
  enabled=$(echo "$user_json" | jq -r '.enabled')
  if [[ "$enabled" != "true" ]]; then
    echo "[seed/keycloak] bench user '$BENCH_USERNAME' is disabled (enabled=$enabled) — fix it or delete+re-seed" >&2
    exit 1
  fi
  has_pw_cred=$(kc_get "/admin/realms/$REALM/users/$KC_USER_ID/credentials" \
    | jq -r '[.[] | select(.type=="password")] | length')
  if [[ "${has_pw_cred:-0}" -lt 1 ]]; then
    echo "[seed/keycloak] bench user '$BENCH_USERNAME' has no password credential set — fix it or delete+re-seed" >&2
    exit 1
  fi
  # Any lingering required action (e.g. VERIFY_PROFILE) makes ROPC fail 400
  # "Account is not fully set up" — verify none remain after the PUT above.
  local pending_actions
  pending_actions=$(echo "$user_json" | jq -r '(.requiredActions // []) | length')
  if [[ "${pending_actions:-0}" -gt 0 ]]; then
    echo "[seed/keycloak] bench user '$BENCH_USERNAME' still has pending requiredActions ($(echo "$user_json" | jq -c '.requiredActions')) — ROPC login will fail 'Account is not fully set up'" >&2
    exit 1
  fi

  # The password hash the bench user actually got: algorithm, iterations and
  # Argon2 memory/parallelism, from the credential's credentialData (no salt,
  # no hash: those live in secretData, which is never read here). Written
  # beside the seed env and copied into every cell's meta.json as
  # "credential_hash", so a run that overrides Keycloak's Argon2 parameters
  # (BENCH_KC_EXTRA_ARGS) proves it from the metadata alone.
  local pwhash
  pwhash=$(kc_get "/admin/realms/$REALM/users/$KC_USER_ID/credentials" \
    | jq -c '[.[] | select(.type=="password")][0].credentialData // "{}" | fromjson
             | {algorithm, iterations: .hashIterations,
                memory_kib: (.additionalParameters.memory[0] // null),
                parallelism: (.additionalParameters.parallelism[0] // null),
                type: (.additionalParameters.type[0] // null)}')
  printf '%s\n' "$pwhash" > "$SEED_DIR/keycloak.pwhash.json"
  echo "[seed/keycloak] bench user password hash: $pwhash"
  # BENCH_KC_EXPECT_ARGON2="<memory KiB>/<iterations>/<parallelism>" fails the
  # seed unless the stored hash used exactly those parameters.
  if [[ -n "${BENCH_KC_EXPECT_ARGON2:-}" ]]; then
    local got
    got=$(echo "$pwhash" | jq -r '"\(.memory_kib)/\(.iterations)/\(.parallelism)"')
    if [[ "$(echo "$pwhash" | jq -r .algorithm)" != "argon2" ]] || [[ "$got" != "$BENCH_KC_EXPECT_ARGON2" ]]; then
      echo "[seed/keycloak] password hash is $pwhash, expected argon2 $BENCH_KC_EXPECT_ARGON2 (BENCH_KC_EXPECT_ARGON2) — the Argon2 options did not take effect" >&2
      exit 1
    fi
  fi

  write_seed
}

# ---------------------------------------------------------------------------
seed_zitadel() {
  # Zitadel has no scriptable password grant, so provisioning goes through its
  # management API authenticated with the admin PAT that the compose mints on
  # first-init (ZITADEL_FIRSTINSTANCE_PATPATH -> /machinekey/pat.txt). We read
  # that PAT and create:
  #   * a machine (service) user + generated secret  -> the client_credentials
  #     client the token/refresh scenarios use (BENCH_CLIENT_ID/SECRET);
  #   * a project + an API application (BASIC auth)   -> the resource-server the
  #     introspection scenario authenticates as (BENCH_INTROSPECT_CLIENT_ID/SECRET),
  #     because Zitadel introspects with an API app's creds, NOT the machine
  #     user's. The machine-user token is minted with the project in its audience
  #     (see the adapter) so introspection reports it active.
  # Manual override: export BENCH_CLIENT_ID/BENCH_CLIENT_SECRET to skip the API.
  REALM="zitadel"
  local container="${BENCH_ZITADEL_CONTAINER:-bench-zitadel}"

  if [[ -n "${BENCH_CLIENT_ID:-}" ]] && [[ -n "${BENCH_CLIENT_SECRET:-}" ]]; then
    echo "[seed/zitadel] using pre-supplied BENCH_CLIENT_ID/SECRET (manual mode)"
    CLIENT_ID="$BENCH_CLIENT_ID"; CLIENT_SECRET="$BENCH_CLIENT_SECRET"
    PROJECT_ID="${BENCH_PROJECT_ID:-}"
    INTROSPECT_CLIENT_ID="${BENCH_INTROSPECT_CLIENT_ID:-}"
    INTROSPECT_CLIENT_SECRET="${BENCH_INTROSPECT_CLIENT_SECRET:-}"
    write_seed; return
  fi

  # Read the first-init PAT out of the container (docker cp works on the
  # distroless image, which has no shell for `docker exec cat`).
  local patfile; patfile=$(mktemp)
  if ! docker cp "${container}:/machinekey/pat.txt" "$patfile" 2>/dev/null || ! [[ -s "$patfile" ]]; then
    rm -f "$patfile"
    echo "[seed/zitadel] could not read the admin PAT from ${container}:/machinekey/pat.txt." >&2
    echo "               The FIRSTINSTANCE PAT is only minted on a FRESH init, so a DB" >&2
    echo "               volume created before this feature won't have one. Re-provision:" >&2
    echo "                   just target=zitadel bench-down    # wipes the volume (-v)" >&2
    echo "                   just target=zitadel profile=${BENCH_PROFILE:-p0-plaintext} bench-up" >&2
    echo "                   just target=zitadel bench-seed" >&2
    if [[ "${BENCH_ZITADEL_ALLOW_UNSEEDED:-0}" != "1" ]]; then exit 1; fi
    echo "[seed/zitadel] BENCH_ZITADEL_ALLOW_UNSEEDED=1 — writing jwks-only seed." >&2
    CLIENT_ID=""; CLIENT_SECRET=""; write_seed; return
  fi
  local PAT; PAT=$(cat "$patfile"); rm -f "$patfile"

  # The management API is gRPC-backed and proxied through the REST gateway; it
  # accepts requests slightly LATER than the OIDC endpoints that /debug/ready
  # (the bench-up gate) tracks — a create fired immediately 503s with
  # "dial tcp [::1]:8080: connection refused". Pre-flight on an authenticated
  # read until the API is actually live before provisioning.
  echo "[seed/zitadel] waiting for the management API to accept requests"
  local api_deadline=$(( $(date +%s) + 90 ))
  # -k: TLS profiles serve the throwaway private-CA cert (BASE may be https).
  until [[ "$(curl -sk -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $PAT" "$BASE/auth/v1/users/me")" = "200" ]]; do
    if [[ "$(date +%s)" -ge "$api_deadline" ]]; then
      echo "[seed/zitadel] TIMEOUT: management API did not become ready at $BASE" >&2
      exit 1
    fi
    sleep 2
  done

  # Management-API helper: JSON call with the PAT; fail closed on any non-2xx.
  zapi() {
    local method="$1" path="$2" body="${3:-}" resp code
    resp=$(curl -sSk -H "Authorization: Bearer $PAT" -H "Content-Type: application/json" \
      -X "$method" "$BASE$path" ${body:+--data "$body"} -w $'\n%{http_code}') || return 1
    code="${resp##*$'\n'}"; resp="${resp%$'\n'*}"
    if [[ "$code" -lt 200 ]] || [[ "$code" -ge 300 ]]; then
      echo "[seed/zitadel] $method $path -> HTTP $code: $resp" >&2; return 1
    fi
    printf '%s' "$resp"
  }

  echo "[seed/zitadel] creating machine (service) user for client_credentials"
  local mu
  mu=$(zapi POST /management/v1/users/machine \
    '{"userName":"bench-client","name":"bench-client","description":"AXIAM benchmark client_credentials user","accessTokenType":"ACCESS_TOKEN_TYPE_BEARER"}') || exit 1
  local mu_id; mu_id=$(echo "$mu" | jq -r '.userId')

  echo "[seed/zitadel] generating machine-user secret"
  local sec
  sec=$(zapi PUT "/management/v1/users/$mu_id/secret" '{}') || exit 1
  CLIENT_ID=$(echo "$sec" | jq -r '.clientId')
  CLIENT_SECRET=$(echo "$sec" | jq -r '.clientSecret')

  echo "[seed/zitadel] creating project + API application (introspection client)"
  local proj
  proj=$(zapi POST /management/v1/projects '{"name":"bench-project"}') || exit 1
  PROJECT_ID=$(echo "$proj" | jq -r '.id')
  local apiapp
  apiapp=$(zapi POST "/management/v1/projects/$PROJECT_ID/apps/api" \
    '{"name":"bench-introspect","authMethodType":"API_AUTH_METHOD_TYPE_BASIC"}') || exit 1
  INTROSPECT_CLIENT_ID=$(echo "$apiapp" | jq -r '.clientId')
  INTROSPECT_CLIENT_SECRET=$(echo "$apiapp" | jq -r '.clientSecret')

  [[ -n "$CLIENT_ID" ]] && [[ -n "$CLIENT_SECRET" ]] && [[ -n "$PROJECT_ID" ]] \
    && [[ -n "$INTROSPECT_CLIENT_ID" ]] && [[ -n "$INTROSPECT_CLIENT_SECRET" ]] \
    || { echo "[seed/zitadel] provisioning returned an empty id/secret" >&2; exit 1; }
  echo "[seed/zitadel] provisioned client_id=$CLIENT_ID project=$PROJECT_ID"

  # --- D5: human bench user + password, for a REAL password check via the
  # session API v2 (see targets.js zitadel.login()). Deliberately soft-fail
  # here (warn + continue with the machine-user-only fixture) rather than
  # exit 1 like the rest of this function: the D5 spec calls for a graceful
  # A3-style fallback to client_credentials when the session flow can't be
  # provisioned/exercised, not a hard seed failure over what is otherwise a
  # perfectly usable fixture for every other scenario. If a human user IS
  # reported created, the smoke check below (smoke_zitadel) verifies the
  # session-create flow end-to-end and DOES fail closed (A2) — a seed that
  # looks complete but can't actually log in must not pass silently.
  #
  # Uses management v1 (POST /management/v1/users/human), the human-user
  # counterpart of the /management/v1/users/machine call above, for
  # consistency with the rest of this function. Like the machine
  # user/project/app above, this assumes a fresh instance per seed run (the
  # FIRSTINSTANCE PAT comment above already documents that re-seeding without
  # wiping the volume is unsupported for zitadel), so no create-or-find
  # idempotency handling is attempted — a 409 here is treated the same as any
  # other failure: warn and fall back.
  echo "[seed/zitadel] creating benchmark human user (password login, D5)"
  # The password MUST be passed as "initialPassword" — that is the field name in
  # the management-v1 AddHumanUserRequest schema. A top-level "password" key (the
  # v2 user-API shape) is an UNKNOWN field to the v1 gRPC gateway and is silently
  # dropped: the create returns 200 but the user lands in USER_STATE_INITIAL with
  # NO usable password, so the later session-create smoke check fails with
  # "User has not set a password (COMMAND-3nJ4t)". initialPassword creates the
  # user already ACTIVE (change-not-required) so the password login works.
  local hu_resp hu_code hu_body
  hu_resp=$(curl -sSk -H "Authorization: Bearer $PAT" -H "Content-Type: application/json" \
    -X POST "$BASE/management/v1/users/human" \
    --data "{\"userName\":\"$BENCH_USERNAME\",\"profile\":{\"firstName\":\"Bench\",\"lastName\":\"User\"},\"email\":{\"email\":\"bench@bench.dev\",\"isEmailVerified\":true},\"initialPassword\":\"$BENCH_PASSWORD\"}" \
    -w $'\n%{http_code}') || hu_resp=$'\n000'
  hu_code="${hu_resp##*$'\n'}"; hu_body="${hu_resp%$'\n'*}"
  if [[ "$hu_code" -ge 200 ]] 2>/dev/null && [[ "$hu_code" -lt 300 ]] 2>/dev/null; then
    ZITADEL_USER_ID=$(echo "$hu_body" | jq -r '.userId // empty' 2>/dev/null || true)
  fi
  if [[ -n "${ZITADEL_USER_ID:-}" ]]; then
    # Session-create is an admin/management-style call, so it needs its own
    # bearer credential at k6-request time — reuse the instance PAT read
    # above (already proven against the management API by every zapi() call
    # in this function) rather than minting a separate one.
    ZITADEL_SESSION_PAT="$PAT"
    echo "[seed/zitadel] provisioned human user id=$ZITADEL_USER_ID (session-login enabled)"
  else
    echo "[seed/zitadel] WARNING: human user creation failed (HTTP $hu_code): $hu_body" >&2
    echo "[seed/zitadel] WARNING: zitadel.login() will fall back to client_credentials (tagged fallback: true — see D5 guard in targets.js)" >&2
  fi

  write_seed
}

# ---------------------------------------------------------------------------
# authentik. Provisioned through its REST API (/api/v3) with the bootstrap API
# token `just target=authentik bench-up` generated and handed to the container
# (AUTHENTIK_BOOTSTRAP_TOKEN), not through a blueprint. Why the API and not the
# declarative mechanism: a blueprint is applied asynchronously by the worker,
# so the seed would have to poll for it anyway; it can only inject a secret
# through an `!Env` tag, i.e. one more variable in the container's environment;
# and it cannot hand the generated client secret back to this script. The API
# gives each object's id and the generated client secret in the response, which
# is the same shape the Keycloak and Zitadel seeds work in, and lets every
# fixture be created-or-found and verified.
#
# What it provisions:
#   * an OAuth2/OpenID provider `bench-provider`: confidential client
#     `bench-client` (id fixed, secret generated by authentik), grant types
#     authorization_code / refresh_token / client_credentials / password
#     (authentik 2026.x REFUSES every grant on a provider whose `grant_types`
#     list is empty), the openid/profile/email scope mappings,
#     and a signing key so tokens are RS256 and the JWKS is not empty;
#   * an application `bench-app` bound to it (the JWKS URL is per application);
#   * the bench user, with a password generated per run;
#   * an app-password token for that user — see targets.js authentik.login()
#     for why the ROPC grant needs it and why it is only ever used in setup().
#
# Credentials: the bench user's password is generated here unless
# BENCH_AUTHENTIK_USER_PASSWORD supplies one. Nothing below prints the admin
# token, the client secret, the password or the app-password token; failure
# paths print status codes and error summaries only.
seed_authentik() {
  command -v jq >/dev/null || { echo "[seed/authentik] jq is required (see README prerequisites)"; exit 1; }
  command -v openssl >/dev/null || { echo "[seed/authentik] openssl is required to generate the bench user's password"; exit 1; }
  REALM="bench"
  AK_APP_SLUG="bench-app"
  AK_FLOW_SLUG="default-authentication-flow"
  local container="${BENCH_AUTHENTIK_CONTAINER:-bench-authentik}"

  # The admin API token: pre-supplied, or read back out of the running
  # container's environment (the way seed_zitadel reads its PAT out of its
  # container) — it is generated per run, so there is nothing else to read it
  # from.
  local AKT="${BENCH_AUTHENTIK_ADMIN_TOKEN:-}"
  if [[ -z "$AKT" ]]; then
    AKT=$(docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$container" 2>/dev/null \
      | sed -n 's/^AUTHENTIK_BOOTSTRAP_TOKEN=//p' | head -1) || AKT=""
  fi
  if [[ -z "$AKT" ]]; then
    echo "[seed/authentik] could not read AUTHENTIK_BOOTSTRAP_TOKEN from the ${container} container." >&2
    echo "                 The bootstrap token only exists on a stack brought up by" >&2
    echo "                 'just target=authentik bench-up' (and only takes effect against an" >&2
    echo "                 empty database), so re-provision:" >&2
    echo "                     just target=authentik bench-down    # wipes the volumes (-v)" >&2
    echo "                     just target=authentik bench-up" >&2
    echo "                     just target=authentik bench-seed" >&2
    exit 1
  fi
  mask_for_ci "$AKT"

  # JSON call with the admin token. Prints the body; fails closed on non-2xx
  # (the failure message carries the status and a short body, never the
  # request, so a password or secret in a request cannot reach the log).
  ak_api() {  # METHOD PATH [JSON]
    local method="$1" path="$2" data="${3:-}" resp code body
    if [[ -n "$data" ]]; then
      resp=$(curl -sSk -X "$method" "$BASE$path" -H "Authorization: Bearer $AKT" \
        -H 'Content-Type: application/json' --data "$data" -w $'\n%{http_code}') || return 1
    else
      resp=$(curl -sSk -X "$method" "$BASE$path" -H "Authorization: Bearer $AKT" \
        -H 'Content-Type: application/json' -w $'\n%{http_code}') || return 1
    fi
    code="${resp##*$'\n'}"; body="${resp%$'\n'*}"
    case "$code" in
      2??) printf '%s' "$body" ;;
      *) echo "[seed/authentik] $method $path -> HTTP $code: $(printf '%s' "$body" | cut -c1-300)" >&2; return 1 ;;
    esac
  }

  # authentik applies its default blueprints (the flows and the OAuth2 scope
  # mappings every fixture below refers to) in the WORKER, after the server is
  # already answering, and does so slowly under the CPU cap on a first start:
  # the readiness gate in `bench-up` passes minutes before they land. Poll for
  # the objects this seed needs instead of for a fixed time.
  echo "[seed/authentik] waiting for the API and the default blueprints (a first start applies them under the CPU cap — minutes)"
  local deadline=$(( $(date +%s) + ${BENCH_AUTHENTIK_SEED_TIMEOUT:-900} ))
  local scopes_json
  while :; do
    if ak_api GET /api/v3/core/users/me/ >/dev/null 2>&1 \
       && ak_api GET /api/v3/flows/instances/default-provider-authorization-implicit-consent/ >/dev/null 2>&1 \
       && ak_api GET /api/v3/flows/instances/default-provider-invalidation-flow/ >/dev/null 2>&1 \
       && ak_api GET "/api/v3/flows/instances/${AK_FLOW_SLUG}/" >/dev/null 2>&1; then
      scopes_json=$(ak_api GET '/api/v3/propertymappings/provider/scope/?page_size=100' 2>/dev/null || true)
      if [[ "$(printf '%s' "$scopes_json" | jq -r '[.results[]? | select(.scope_name=="openid" or .scope_name=="profile" or .scope_name=="email")] | length' 2>/dev/null || echo 0)" = "3" ]]; then
        break
      fi
    fi
    if [[ "$(date +%s)" -ge "$deadline" ]]; then
      echo "[seed/authentik] TIMEOUT: the default blueprints were not applied at $BASE (check: just target=authentik bench-logs 200 worker)" >&2
      exit 1
    fi
    sleep 5
  done

  local authz_flow inval_flow sign_key scope_pks
  authz_flow=$(ak_api GET /api/v3/flows/instances/default-provider-authorization-implicit-consent/ | jq -r '.pk // empty')
  inval_flow=$(ak_api GET /api/v3/flows/instances/default-provider-invalidation-flow/ | jq -r '.pk // empty')
  # The first key pair that holds a private key: authentik's own self-signed
  # certificate. Without a signing key authentik signs with the client secret
  # (HS256) and publishes an EMPTY JWKS.
  sign_key=$(ak_api GET '/api/v3/crypto/certificatekeypairs/?has_key=true&page_size=50' | jq -r '[.results[]? | select(.private_key_available==true)][0].pk // empty')
  scope_pks=$(printf '%s' "$scopes_json" | jq -c '[.results[] | select(.scope_name=="openid" or .scope_name=="profile" or .scope_name=="email") | .pk]')
  { [[ -n "$authz_flow" ]] && [[ -n "$inval_flow" ]] && [[ -n "$sign_key" ]]; } \
    || { echo "[seed/authentik] a default flow or the signing key pair is missing (authorization=$authz_flow invalidation=$inval_flow signing_key=$sign_key)" >&2; exit 1; }

  echo "[seed/authentik] creating/updating the OAuth2/OpenID provider bench-provider"
  local spec prov_pk prov_json
  spec=$(jq -n --arg a "$authz_flow" --arg i "$inval_flow" --arg k "$sign_key" --argjson m "$scope_pks" '{
    name: "bench-provider",
    authorization_flow: $a,
    invalidation_flow: $i,
    client_type: "confidential",
    client_id: "bench-client",
    redirect_uris: [{matching_mode: "strict", url: "http://localhost/cb"}],
    property_mappings: $m,
    signing_key: $k,
    include_claims_in_id_token: true,
    grant_types: ["authorization_code", "refresh_token", "client_credentials", "password"]
  }')
  prov_pk=$(ak_api GET '/api/v3/providers/oauth2/?name=bench-provider' | jq -r '[.results[]? | select(.name=="bench-provider")][0].pk // empty')
  if [[ -z "$prov_pk" ]]; then
    prov_pk=$(ak_api POST /api/v3/providers/oauth2/ "$spec" | jq -r '.pk // empty')
  else
    # Converge a provider left by an earlier seed rather than trusting it.
    ak_api PATCH "/api/v3/providers/oauth2/${prov_pk}/" "$spec" >/dev/null
  fi
  [[ -n "$prov_pk" ]] || { echo "[seed/authentik] could not create or find provider bench-provider" >&2; exit 1; }
  prov_json=$(ak_api GET "/api/v3/providers/oauth2/${prov_pk}/")
  CLIENT_ID=$(printf '%s' "$prov_json" | jq -r '.client_id // empty')
  CLIENT_SECRET=$(printf '%s' "$prov_json" | jq -r '.client_secret // empty')
  mask_for_ci "$CLIENT_SECRET"
  [[ -n "$CLIENT_ID" ]] && [[ -n "$CLIENT_SECRET" ]] \
    || { echo "[seed/authentik] provider ${prov_pk} has no client id/secret in its read-back" >&2; exit 1; }
  # VERIFY the attributes the scenarios depend on — an object that EXISTS is
  # not proof it is CONFIGURED (the Keycloak seed learned this the hard way).
  local grants
  grants=$(printf '%s' "$prov_json" | jq -r '(.grant_types // []) | join(",")')
  for g in client_credentials password refresh_token; do
    case ",$grants," in
      *",$g,"*) ;;
      *) echo "[seed/authentik] provider bench-provider lacks grant type '$g' (has: ${grants:-none}) — authentik refuses every grant a provider does not list" >&2; exit 1 ;;
    esac
  done
  [[ "$(printf '%s' "$prov_json" | jq -r '.client_type')" = "confidential" ]] \
    || { echo "[seed/authentik] provider bench-provider is not a confidential client" >&2; exit 1; }
  [[ -n "$(printf '%s' "$prov_json" | jq -r '.signing_key // empty')" ]] \
    || { echo "[seed/authentik] provider bench-provider has no signing key (its JWKS would be empty)" >&2; exit 1; }

  echo "[seed/authentik] creating/updating the application bench-app"
  local app_json
  app_json=$(jq -n --argjson p "$prov_pk" '{name: "bench-app", slug: "bench-app", provider: $p}')
  if [[ -n "$(ak_api GET '/api/v3/core/applications/?slug=bench-app' | jq -r '[.results[]? | select(.slug=="bench-app")][0].slug // empty')" ]]; then
    ak_api PATCH /api/v3/core/applications/bench-app/ "$app_json" >/dev/null
  else
    ak_api POST /api/v3/core/applications/ "$app_json" >/dev/null
  fi

  echo "[seed/authentik] creating/updating the benchmark user"
  local user_pk
  user_pk=$(ak_api GET "/api/v3/core/users/?username=${BENCH_USERNAME}" | jq -r --arg u "$BENCH_USERNAME" '[.results[]? | select(.username==$u)][0].pk // empty')
  if [[ -z "$user_pk" ]]; then
    user_pk=$(ak_api POST /api/v3/core/users/ "$(jq -n --arg u "$BENCH_USERNAME" \
      '{username: $u, name: "Bench User", email: "bench@bench.invalid", is_active: true, path: "users", type: "internal"}')" \
      | jq -r '.pk // empty')
  else
    ak_api PATCH "/api/v3/core/users/${user_pk}/" '{"is_active": true}' >/dev/null
  fi
  [[ -n "$user_pk" ]] || { echo "[seed/authentik] could not create or find user '$BENCH_USERNAME'" >&2; exit 1; }
  # Generated per run (this script's top-of-file default is for the targets
  # whose seeds predate that rule and is deliberately not used here).
  BENCH_PASSWORD="${BENCH_AUTHENTIK_USER_PASSWORD:-Bn-$(openssl rand -hex 16)-Aa1}"
  mask_for_ci "$BENCH_PASSWORD"
  ak_api POST "/api/v3/core/users/${user_pk}/set_password/" "$(jq -n --arg p "$BENCH_PASSWORD" '{password: $p}')" >/dev/null

  echo "[seed/authentik] creating the bench user's app-password token (ROPC setup path)"
  # Delete-then-create: the key is only meaningful for one seed, and a token
  # left by an earlier seed may belong to a user that no longer exists.
  ak_api DELETE /api/v3/core/tokens/bench-user-app-password/ >/dev/null 2>&1 || true
  ak_api POST /api/v3/core/tokens/ "$(jq -n --argjson u "$user_pk" \
    '{identifier: "bench-user-app-password", intent: "app_password", user: $u, expiring: false}')" >/dev/null
  AK_USER_TOKEN=$(ak_api GET /api/v3/core/tokens/bench-user-app-password/view_key/ | jq -r '.key // empty')
  mask_for_ci "$AK_USER_TOKEN"
  [[ -n "$AK_USER_TOKEN" ]] || { echo "[seed/authentik] could not read the app-password token's key" >&2; exit 1; }

  # authentik introspects with the provider's own client credentials (no
  # separate resource-server client, unlike Zitadel), so INTROSPECT_CLIENT_*
  # stay empty and the adapter uses BENCH_CLIENT_ID/SECRET.
  echo "[seed/authentik] provisioned client_id=$CLIENT_ID application=$AK_APP_SLUG user=$BENCH_USERNAME"
  write_seed
}

# ---------------------------------------------------------------------------
# Post-seed smoke checks: exercise one real request per scenario-critical flow
# per target against the objects just seeded/verified above. A seed step that
# LOOKS complete (objects exist, attributes verified) can still fail at request
# time (wrong grant type, wrong scope, misconfigured issuer, …) — this section
# catches that before the k6 matrix does, and run-benchmark.sh refuses to start
# without the resulting results/<target>.seed.ok marker (see A2.3).
smoke_fail() {  # LABEL BODY
  mkdir -p "$SMOKE_FAIL_DIR"
  local label="$1" body="$2" f
  f="$SMOKE_FAIL_DIR/${label}.txt"
  printf '%s\n' "$body" > "$f"
  echo "[seed/smoke] FAIL: $label — response saved to $f" >&2
  echo "$body" >&2
  exit 1
}

# Form-encoded POST; asserts status; prints body. Usage:
#   smoke_form LABEL URL "k=v&k2=v2" [expected_status=200]
smoke_form() {
  local label="$1" url="$2" data="$3" expect="${4:-200}" resp code body
  resp=$(curl -sSk -X POST "$url" -H 'Content-Type: application/x-www-form-urlencoded' \
    -d "$data" -w $'\n%{http_code}') || smoke_fail "$label" "curl request failed"
  code="${resp##*$'\n'}"; body="${resp%$'\n'*}"
  [[ "$code" = "$expect" ]] || smoke_fail "${label} (HTTP $code, expected $expect)" "$body"
  printf '%s' "$body"
}

# Bearer-authenticated GET; asserts status; prints body.
# Usage: smoke_get LABEL URL "Authorization: Bearer <token>" [expect=200]
smoke_get() {
  local label="$1" url="$2" auth="$3" expect="${4:-200}" resp code body
  resp=$(curl -sSk -H "$auth" "$url" -w $'\n%{http_code}') || smoke_fail "$label" "curl request failed"
  code="${resp##*$'\n'}"; body="${resp%$'\n'*}"
  [[ "$code" = "$expect" ]] || smoke_fail "${label} (HTTP $code, expected $expect)" "$body"
  printf '%s' "$body"
}

smoke_axiam() {
  echo "[seed/smoke/axiam] client_credentials"
  local cc_body cc_token cc_refresh
  cc_body=$(smoke_form axiam-client-credentials \
    "$BASE/oauth2/token?tenant_id=$TENANT_ID" \
    "grant_type=client_credentials&client_id=$CLIENT_ID&client_secret=$CLIENT_SECRET&scope=openid")
  cc_token=$(echo "$cc_body" | jq -r '.access_token // empty')
  [[ -n "$cc_token" ]] || smoke_fail axiam-client-credentials-no-token "$cc_body"

  echo "[seed/smoke/axiam] client_credentials (validator service account)"
  smoke_form axiam-validator-client-credentials "$BASE/oauth2/token?tenant_id=$TENANT_ID" \
    "grant_type=client_credentials&client_id=$VALIDATOR_CLIENT_ID&client_secret=$VALIDATOR_CLIENT_SECRET" >/dev/null

  echo "[seed/smoke/axiam] introspect (of the just-minted token)"
  smoke_form axiam-introspect "$BASE/oauth2/introspect?tenant_id=$TENANT_ID" \
    "token=$cc_token&client_id=$CLIENT_ID&client_secret=$CLIENT_SECRET" >/dev/null

  cc_refresh=$(echo "$cc_body" | jq -r '.refresh_token // empty')
  if [[ -n "$cc_refresh" ]]; then
    echo "[seed/smoke/axiam] refresh"
    smoke_form axiam-refresh "$BASE/oauth2/token?tenant_id=$TENANT_ID" \
      "grant_type=refresh_token&refresh_token=$cc_refresh&client_id=$CLIENT_ID&client_secret=$CLIENT_SECRET" >/dev/null
  else
    echo "[seed/smoke/axiam] no refresh_token in the client_credentials response — skipping refresh smoke check (token_refresh.js tags this comparability: fallback-op)"
  fi

  echo "[seed/smoke/axiam] user login (ROPC-equivalent, /api/v1/auth/login)"
  local LJAR; LJAR="$(mktemp)"
  local login_resp login_code login_body user_access user_csrf
  login_resp=$(curl -sSk -c "$LJAR" -X POST "$BASE/api/v1/auth/login" -H "Content-Type: application/json" \
    -d "{\"org_slug\":\"$ORG_SLUG\",\"tenant_slug\":\"$TENANT_SLUG\",\"username_or_email\":\"$BENCH_USERNAME\",\"password\":\"$BENCH_PASSWORD\"}" \
    -w $'\n%{http_code}')
  login_code="${login_resp##*$'\n'}"; login_body="${login_resp%$'\n'*}"
  if [[ "$login_code" != "200" ]]; then rm -f "$LJAR"; smoke_fail axiam-user-login "$login_body"; fi
  user_access="$(awk -F'\t' '$6=="axiam_access"{v=$7} END{print v}' "$LJAR")"
  user_csrf="$(awk -F'\t' '$6=="axiam_csrf"{v=$7} END{print v}' "$LJAR")"
  if [[ -z "$user_access" ]]; then rm -f "$LJAR"; smoke_fail axiam-user-login-no-cookie "$login_body"; fi

  echo "[seed/smoke/axiam] userinfo (with the user token)"
  local ui_resp ui_code ui_body
  ui_resp=$(curl -sSk -H "Authorization: Bearer $user_access" "$BASE/oauth2/userinfo" -w $'\n%{http_code}')
  ui_code="${ui_resp##*$'\n'}"; ui_body="${ui_resp%$'\n'*}"
  if [[ "$ui_code" != "200" ]]; then rm -f "$LJAR"; smoke_fail axiam-userinfo "$ui_body"; fi

  echo "[seed/smoke/axiam] REST authz check"
  local az_resp az_code az_body allowed
  az_resp=$(curl -sSk -b "$LJAR" -X POST "$BASE/api/v1/authz/check" -H "Content-Type: application/json" \
    -H "X-CSRF-Token: $user_csrf" -d "{\"action\":\"read\",\"resource_id\":\"$RESOURCE_ID\"}" -w $'\n%{http_code}')
  az_code="${az_resp##*$'\n'}"; az_body="${az_resp%$'\n'*}"
  rm -f "$LJAR"
  [[ "$az_code" = "200" ]] || smoke_fail axiam-authz-check "$az_body"
  allowed=$(echo "$az_body" | jq -r '.allowed // empty')
  [[ "$allowed" = "true" ]] || smoke_fail axiam-authz-check-not-allowed "$az_body"

  echo "[seed/smoke/axiam] all smoke checks passed"
}

smoke_keycloak() {
  echo "[seed/smoke/keycloak] ROPC login"
  local ropc_body ropc_token ropc_refresh
  ropc_body=$(smoke_form keycloak-ropc-login "$BASE/realms/$REALM/protocol/openid-connect/token" \
    "grant_type=password&client_id=$CLIENT_ID&client_secret=$CLIENT_SECRET&username=$BENCH_USERNAME&password=$BENCH_PASSWORD&scope=openid")
  ropc_token=$(echo "$ropc_body" | jq -r '.access_token // empty')
  ropc_refresh=$(echo "$ropc_body" | jq -r '.refresh_token // empty')
  [[ -n "$ropc_token" ]] || smoke_fail keycloak-ropc-login-no-token "$ropc_body"

  echo "[seed/smoke/keycloak] client_credentials"
  smoke_form keycloak-client-credentials "$BASE/realms/$REALM/protocol/openid-connect/token" \
    "grant_type=client_credentials&client_id=$CLIENT_ID&client_secret=$CLIENT_SECRET&scope=openid" >/dev/null

  echo "[seed/smoke/keycloak] introspect (of the just-minted ROPC token)"
  smoke_form keycloak-introspect "$BASE/realms/$REALM/protocol/openid-connect/token/introspect" \
    "token=$ropc_token&client_id=$CLIENT_ID&client_secret=$CLIENT_SECRET" >/dev/null

  if [[ -n "$ropc_refresh" ]]; then
    echo "[seed/smoke/keycloak] refresh"
    smoke_form keycloak-refresh "$BASE/realms/$REALM/protocol/openid-connect/token" \
      "grant_type=refresh_token&refresh_token=$ropc_refresh&client_id=$CLIENT_ID&client_secret=$CLIENT_SECRET" >/dev/null
  else
    echo "[seed/smoke/keycloak] no refresh_token issued by ROPC — skipping refresh smoke check"
  fi

  echo "[seed/smoke/keycloak] userinfo (with the user token)"
  smoke_get keycloak-userinfo "$BASE/realms/$REALM/protocol/openid-connect/userinfo" \
    "Authorization: Bearer $ropc_token" >/dev/null

  echo "[seed/smoke/keycloak] all smoke checks passed"
}

smoke_zitadel() {
  if [[ -z "${CLIENT_ID:-}" ]] || [[ -z "${CLIENT_SECRET:-}" ]]; then
    echo "[seed/smoke/zitadel] skip: no client provisioned (BENCH_ZITADEL_ALLOW_UNSEEDED jwks-only mode)"
    return
  fi
  local scope="openid"
  [[ -n "${PROJECT_ID:-}" ]] && scope="openid urn:zitadel:iam:org:project:id:${PROJECT_ID}:aud"

  echo "[seed/smoke/zitadel] client_credentials (login is a fallback op for zitadel — see A3)"
  local cc_body cc_token cc_refresh
  cc_body=$(smoke_form zitadel-client-credentials "$BASE/oauth/v2/token" \
    "grant_type=client_credentials&client_id=$CLIENT_ID&client_secret=$CLIENT_SECRET&scope=$scope")
  cc_token=$(echo "$cc_body" | jq -r '.access_token // empty')
  [[ -n "$cc_token" ]] || smoke_fail zitadel-client-credentials-no-token "$cc_body"

  if [[ -n "${INTROSPECT_CLIENT_ID:-}" ]] && [[ -n "${INTROSPECT_CLIENT_SECRET:-}" ]]; then
    echo "[seed/smoke/zitadel] introspect (of the just-minted token, via the resource-server app)"
    smoke_form zitadel-introspect "$BASE/oauth/v2/introspect" \
      "token=$cc_token&client_id=$INTROSPECT_CLIENT_ID&client_secret=$INTROSPECT_CLIENT_SECRET" >/dev/null
  else
    echo "[seed/smoke/zitadel] no introspection client provisioned — skipping introspect smoke check"
  fi

  cc_refresh=$(echo "$cc_body" | jq -r '.refresh_token // empty')
  if [[ -n "$cc_refresh" ]]; then
    echo "[seed/smoke/zitadel] refresh"
    smoke_form zitadel-refresh "$BASE/oauth/v2/token" \
      "grant_type=refresh_token&refresh_token=$cc_refresh&client_id=$CLIENT_ID&client_secret=$CLIENT_SECRET" >/dev/null
  else
    echo "[seed/smoke/zitadel] no refresh_token issued — skipping refresh smoke check (token_refresh.js tags this comparability: fallback-op)"
  fi

  echo "[seed/smoke/zitadel] userinfo"
  smoke_get zitadel-userinfo "$BASE/oidc/v1/userinfo" "Authorization: Bearer $cc_token" >/dev/null

  # D5: real password login via the session API v2. Only exercised when
  # seed_zitadel() reports a provisioned human user + session PAT; when it
  # doesn't (see the soft-fail there), zitadel.login() falls back to
  # client_credentials (A3) and there is nothing session-specific to smoke
  # here — that fallback path is already covered by the client_credentials
  # check above. When a human user WAS reported provisioned, this check is
  # fail-closed (A2): a seed that claims a working session-login fixture but
  # can't actually create a session must not pass silently.
  if [[ -n "${ZITADEL_USER_ID:-}" ]] && [[ -n "${ZITADEL_SESSION_PAT:-}" ]]; then
    echo "[seed/smoke/zitadel] session create (password check) — real password verification"
    local sess_resp sess_code sess_body sess_token
    sess_resp=$(curl -sSk -X POST "$BASE/v2/sessions" \
      -H "Authorization: Bearer $ZITADEL_SESSION_PAT" -H "Content-Type: application/json" \
      -d "{\"checks\":{\"user\":{\"userId\":\"$ZITADEL_USER_ID\"},\"password\":{\"password\":\"$BENCH_PASSWORD\"}}}" \
      -w $'\n%{http_code}') || smoke_fail zitadel-session-create "curl request failed"
    sess_code="${sess_resp##*$'\n'}"; sess_body="${sess_resp%$'\n'*}"
    # Accept 200 or 201: Zitadel v2 create-endpoints are documented/observed
    # returning 201 (what targets.js expects — see the comment there), but
    # this has not been confirmed against a live instance in this sandbox, so
    # the smoke check tolerates either rather than false-failing a seed that
    # actually works. If 200 turns out to be correct, update targets.js's
    # `expect: 201` to match — the acceptance criterion is a real password
    # check happening at all, not the exact status code.
    case "$sess_code" in
      200|201) : ;;
      *) smoke_fail "zitadel-session-create (HTTP $sess_code)" "$sess_body" ;;
    esac
    sess_token=$(echo "$sess_body" | jq -r '.sessionToken // empty')
    [[ -n "$sess_token" ]] || smoke_fail zitadel-session-create-no-token "$sess_body"
  else
    echo "[seed/smoke/zitadel] no human user/session-PAT provisioned — password-login scenario will use the A3 client_credentials fallback (see D5 guard in targets.js)"
  fi

  echo "[seed/smoke/zitadel] all smoke checks passed"
}

# authentik's smoke checks assert more than a status. Two of its answers are
# HTTP 200 on failure — introspection of a token it cannot authenticate the
# caller for ({"active": false}) and a flow-executor password stage handed a
# wrong password (`response_errors` in the challenge) — so "200" proves nothing
# about either, and a status-only check would let a mis-seeded fixture through
# to a two-hour matrix of green-looking failures.
smoke_authentik() {
  # Form POST with every value URL-encoded; prints the body, asserts 200.
  # Usage: ak_form LABEL URL key=value ...
  ak_form() {
    local label="$1" url="$2"; shift 2
    local args=() kv resp code body
    for kv in "$@"; do args+=(--data-urlencode "$kv"); done
    resp=$(curl -sSk -X POST "$url" "${args[@]}" -w $'\n%{http_code}') || smoke_fail "$label" "curl request failed"
    code="${resp##*$'\n'}"; body="${resp%$'\n'*}"
    [[ "$code" = "200" ]] || smoke_fail "${label} (HTTP $code, expected 200)" "$(printf '%s' "$body" | cut -c1-300)"
    printf '%s' "$body"
  }
  local tok="$BASE/application/o/token/"
  local scope="openid profile email"

  echo "[seed/smoke/authentik] client_credentials"
  local cc_body cc_token
  cc_body=$(ak_form authentik-client-credentials "$tok" grant_type=client_credentials \
    "client_id=$CLIENT_ID" "client_secret=$CLIENT_SECRET" "scope=$scope")
  cc_token=$(printf '%s' "$cc_body" | jq -r '.access_token // empty')
  [[ -n "$cc_token" ]] || smoke_fail authentik-client-credentials-no-token "the response carried no access_token"

  echo "[seed/smoke/authentik] introspect (of the just-minted token; must be active, not merely HTTP 200)"
  local in_body
  in_body=$(ak_form authentik-introspect "$BASE/application/o/introspect/" "token=$cc_token" \
    "client_id=$CLIENT_ID" "client_secret=$CLIENT_SECRET")
  [[ "$(printf '%s' "$in_body" | jq -r '.active')" = "true" ]] \
    || smoke_fail authentik-introspect-not-active "introspection answered 200 with active=$(printf '%s' "$in_body" | jq -r '.active') — the client credentials were not accepted"

  echo "[seed/smoke/authentik] JWKS (must publish at least one key)"
  local jw
  jw=$(curl -sSk -w $'\n%{http_code}' "$BASE/application/o/${AK_APP_SLUG}/jwks/") || smoke_fail authentik-jwks "curl request failed"
  [[ "${jw##*$'\n'}" = "200" ]] || smoke_fail "authentik-jwks (HTTP ${jw##*$'\n'})" "$(printf '%s' "${jw%$'\n'*}" | cut -c1-300)"
  [[ "$(printf '%s' "${jw%$'\n'*}" | jq -r '(.keys // []) | length')" -ge 1 ]] \
    || smoke_fail authentik-jwks-empty "the JWKS carries no keys (the provider has no signing key?)"

  echo "[seed/smoke/authentik] ROPC grant with the app-password token (setup path: a real user-subject token)"
  local ropc_body ropc_token ropc_refresh
  ropc_body=$(ak_form authentik-ropc-app-password "$tok" grant_type=password \
    "client_id=$CLIENT_ID" "client_secret=$CLIENT_SECRET" "username=$BENCH_USERNAME" \
    "password=$AK_USER_TOKEN" "scope=$scope")
  ropc_token=$(printf '%s' "$ropc_body" | jq -r '.access_token // empty')
  ropc_refresh=$(printf '%s' "$ropc_body" | jq -r '.refresh_token // empty')
  [[ -n "$ropc_token" ]] || smoke_fail authentik-ropc-no-token "the response carried no access_token"

  echo "[seed/smoke/authentik] the ROPC grant must NOT accept the user's real password (it is not a password login)"
  local neg_code
  neg_code=$(curl -sSk -o /dev/null -w '%{http_code}' -X POST "$tok" --data-urlencode grant_type=password \
    --data-urlencode "client_id=$CLIENT_ID" --data-urlencode "client_secret=$CLIENT_SECRET" \
    --data-urlencode "username=$BENCH_USERNAME" --data-urlencode "password=$BENCH_PASSWORD" \
    --data-urlencode "scope=$scope") || neg_code=000
  if [[ "$neg_code" = "200" ]]; then
    echo "[seed/smoke/authentik] NOTE: the ROPC grant ACCEPTED the real password (HTTP 200). On 2026.8.3 it does not; the targets.js comment and README claim that it does not, and may now be stale." >&2
  fi

  echo "[seed/smoke/authentik] userinfo (with the user token; must carry the user's own claims)"
  local ui_resp ui_code ui_body
  ui_resp=$(curl -sSk -H "Authorization: Bearer $ropc_token" -w $'\n%{http_code}' "$BASE/application/o/userinfo/") || smoke_fail authentik-userinfo "curl request failed"
  ui_code="${ui_resp##*$'\n'}"; ui_body="${ui_resp%$'\n'*}"
  [[ "$ui_code" = "200" ]] || smoke_fail "authentik-userinfo (HTTP $ui_code)" "$(printf '%s' "$ui_body" | cut -c1-300)"
  [[ "$(printf '%s' "$ui_body" | jq -r '.preferred_username // empty')" = "$BENCH_USERNAME" ]] \
    || smoke_fail authentik-userinfo-claims "userinfo did not return preferred_username=$BENCH_USERNAME (got: $(printf '%s' "$ui_body" | jq -c 'keys'))"

  echo "[seed/smoke/authentik] introspect (of the user token)"
  in_body=$(ak_form authentik-introspect-user "$BASE/application/o/introspect/" "token=$ropc_token" \
    "client_id=$CLIENT_ID" "client_secret=$CLIENT_SECRET")
  [[ "$(printf '%s' "$in_body" | jq -r '.active')" = "true" ]] \
    || smoke_fail authentik-introspect-user-not-active "introspection of the user token answered active=$(printf '%s' "$in_body" | jq -r '.active')"

  if [[ -n "$ropc_refresh" ]]; then
    echo "[seed/smoke/authentik] refresh"
    local rf_body
    rf_body=$(ak_form authentik-refresh "$tok" grant_type=refresh_token "refresh_token=$ropc_refresh" \
      "client_id=$CLIENT_ID" "client_secret=$CLIENT_SECRET")
    [[ -n "$(printf '%s' "$rf_body" | jq -r '.access_token // empty')" ]] \
      || smoke_fail authentik-refresh-no-token "the refresh response carried no access_token"
    if [[ -n "$(printf '%s' "$rf_body" | jq -r '.refresh_token // empty')" ]]; then
      echo "[seed/smoke/authentik] refresh rotates the refresh token (a new one was issued)"
    else
      echo "[seed/smoke/authentik] refresh does not rotate (no new refresh token issued) — token_refresh.js reuses the same one"
    fi
  else
    echo "[seed/smoke/authentik] no refresh_token from the ROPC grant (authentik issues them only from the authorization-code and device grants) — token_refresh.js measures its client_credentials fallback and tags the cells fallback-op"
  fi

  echo "[seed/smoke/authentik] password login through the flow executor (the measured login: real password, real hash)"
  local flow="$BASE/api/v3/flows/executor/${AK_FLOW_SLUG}/" fjar fout comp
  fjar=$(mktemp); fout=$(mktemp)
  # `-d` (not `-X POST`) so curl turns the executor's 302 into a GET, as k6 does.
  fl() {  # [JSON body] -> final component; the body lands in $fout
    if [[ -n "${1:-}" ]]; then
      curl -sSkL -c "$fjar" -b "$fjar" -o "$fout" -H 'Content-Type: application/json' -H 'Accept: application/json' -d "$1" "$flow"
    else
      curl -sSkL -c "$fjar" -b "$fjar" -o "$fout" -H 'Accept: application/json' "$flow"
    fi
    jq -r '.component // empty' "$fout" 2>/dev/null
  }
  comp=$(fl) || comp=""
  [[ "$comp" = "ak-stage-identification" ]] || { rm -f "$fjar" "$fout"; smoke_fail authentik-flow-identification "the flow did not open on the identification stage (component=$comp)"; }
  comp=$(fl "$(jq -n --arg u "$BENCH_USERNAME" '{component:"ak-stage-identification",uid_field:$u}')") || comp=""
  [[ "$comp" = "ak-stage-password" ]] || { rm -f "$fjar" "$fout"; smoke_fail authentik-flow-password-stage "identification did not lead to the password stage (component=$comp)"; }
  # Negative control: a wrong password is HTTP 200 too — it must come back as a
  # challenge with `response_errors`, and must NOT advance the flow.
  comp=$(fl "$(jq -n --arg p "$(openssl rand -hex 12)" '{component:"ak-stage-password",password:$p}')") || comp=""
  if [[ "$comp" != "ak-stage-password" ]] || [[ -z "$(jq -r '.response_errors.password[0].string // empty' "$fout")" ]]; then
    rm -f "$fjar" "$fout"
    smoke_fail authentik-flow-wrong-password "a WRONG password was not rejected (component=$comp) — the password login would verify nothing"
  fi
  comp=$(fl "$(jq -n --arg p "$BENCH_PASSWORD" '{component:"ak-stage-password",password:$p}')") || comp=""
  if [[ "$comp" != "xak-flow-redirect" ]]; then
    rm -f "$fjar" "$fout"
    smoke_fail authentik-flow-login "the real password did not complete the flow (component=$comp)"
  fi
  local me
  me=$(curl -sSk -b "$fjar" "$BASE/api/v3/core/users/me/" | jq -r '.user.username // empty' 2>/dev/null) || me=""
  rm -f "$fjar" "$fout"
  [[ "$me" = "$BENCH_USERNAME" ]] || smoke_fail authentik-flow-session "the flow completed but the session is not authenticated as $BENCH_USERNAME (got: ${me:-nobody})"

  echo "[seed/smoke/authentik] all smoke checks passed"
}

case "$TARGET" in
  axiam)    seed_axiam;    smoke_axiam ;;
  keycloak) seed_keycloak; smoke_keycloak ;;
  zitadel)  seed_zitadel;  smoke_zitadel ;;
  authentik) seed_authentik; smoke_authentik ;;
  *) echo "unknown target: $TARGET" >&2; exit 1 ;;
esac

touch "$SEED_OK_MARKER"
echo "[seed] target=$TARGET seeded and smoke-checked OK ($SEED_OK_MARKER)"
