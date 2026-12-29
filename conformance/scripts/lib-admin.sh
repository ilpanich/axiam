# lib-admin.sh — authenticate against AXIAM's admin API (W9). Sourced, not run.
#
# Extracted in W9 because there are now two registrars (FAPI and Basic OP) and
# a conformance user to provision, and three copies of an authentication dance
# is three chances for them to disagree about which one is correct.
#
# What it corrects: the harness previously assumed a bearer token in
# AXIAM_ADMIN_TOKEN, and nothing in AXIAM's admin flow issues one. An
# administrator signs in at POST /api/v1/auth/login with an ORG SLUG (login is
# ambiguous without it — "must provide org_id or org_slug") and receives a
# session: an HttpOnly cookie, plus an X-CSRF-Token response header that every
# subsequent mutating request must echo. Miss the CSRF header and writes fail
# with an error about the token rather than about the credential, which sends
# you looking in the wrong place.
#
# An administrator with MFA gets no session from that first call: AXIAM answers
# 202 with a challenge token, and the session comes from POST
# /api/v1/auth/mfa/verify with a TOTP code, which is prompted for here.
#
# Where OPAQUE is enabled the first call is its two-step exchange instead, as in
# the console: the password itself is then never sent.
#
# A bearer is still honoured when AXIAM_ADMIN_TOKEN is set, for a deployment
# that provisions with a service account's client_credentials token.
#
# Exports: axiam_api (method path [body]) — a curl wrapper carrying whichever
# credential was established, and the CSRF header when there is one.

# shellcheck shell=bash

_ADMIN_JAR=""
_ADMIN_CSRF=""
_ADMIN_MODE=""
# The tenant the admin's own account lives in; AXIAM_TENANT_ID is the one acted on.
_ADMIN_HOME_TENANT=""

# The base URL the HARNESS uses. Distinct from AXIAM_ISSUER, which is the name
# the suite's CONTAINER uses; see suite.env.
axiam_admin_base() {
  echo "${AXIAM_ADMIN_BASE_URL:-$AXIAM_ISSUER}"
}

# TLS: verify against the conformance CA rather than disabling verification.
# The harness mints AXIAM's certificate from that CA (gen-certs.sh), so there is
# a correct answer available and no reason to accept any certificate — this
# connection carries an administrator's password. A deployed AXIAM (the hosted
# suite's target) has a publicly trusted certificate instead, so there admin_login
# leaves curl its system trust store.
axiam_ca_bundle() {
  local ca="${AXIAM_CA:-certs/ca.crt}"
  case "$ca" in /*) echo "$ca" ;; *) echo "$HERE/$ca" ;; esac
}

# _admin_post <path> <json-body> <header-file> <body-file> — prints the status.
_admin_post() {
  curl -sS -o "$4" -w '%{http_code}' -D "$3" -c "$_ADMIN_JAR" \
    -H 'Content-Type: application/json' -d "$2" "$(axiam_admin_base)$1" || true
}

# _opaque <login|register> <password> <start-function>
#
# Runs the client half of an OPAQUE exchange with the repository's own client
# (crates/axiam-opaque/examples/client.rs) and prints its final message. The
# start function gets the client's first message and prints the server's answer.
# AXIAM_OPAQUE_CLIENT names a client built beforehand; otherwise cargo builds it.
_opaque() {
  local message in out client=("${AXIAM_OPAQUE_CLIENT:-}")
  if [ -z "${client[0]}" ]; then
    command -v cargo >/dev/null || {
      echo "[admin] this organization uses OPAQUE, and its client needs cargo (a Rust toolchain)" >&2
      return 1
    }
    client=(cargo run --quiet --locked --manifest-path "$HERE/../Cargo.toml" -p axiam-opaque --example client --)
  fi
  # Its messages, cargo's warnings included, matter only when it fails.
  local log; log="$(mktemp)"
  coproc OPAQUE_CLIENT { "${client[@]}" "$1" 2>"$log"; }
  # Own descriptors: bash closes the coproc's when the client exits, which can
  # be before its last line is read.
  exec {out}<&"${OPAQUE_CLIENT[0]}" {in}>&"${OPAQUE_CLIENT[1]}"
  printf '%s\n' "$2" >&"$in"
  if read -r message <&"$out" && "$3" "$message" | jq -c . >&"$in" && read -r message <&"$out"; then
    rm -f "$log"
    printf '%s\n' "$message"
  else
    tail -n 5 "$log" >&2
    rm -f "$log"
    return 1
  fi
}

# Reads slug, user, hdr and resp of admin_login.
_opaque_login_start() {
  _admin_post /api/v1/auth/opaque/login/start \
    "$(jq -n --arg s "$slug" --arg u "$user" --arg k "$1" '{org_slug:$s, username_or_email:$u, ke1:$k}')" \
    "$hdr" "$resp" >/dev/null
  cat "$resp"
}

_opaque_register_start() {
  axiam_api POST /api/v1/auth/opaque/register/start \
    "$(jq -n --arg t "$AXIAM_TENANT_ID" --arg r "$1" '{tenant_id:$t, registration_request:$r}')" | tee "$_OPAQUE_START"
}

# opaque_enrollment <password> — the `opaque` member of a user-creation request
# in this session's tenant, or `null` when that tenant does not use OPAQUE.
opaque_enrollment() {
  local record answer
  answer="$(axiam_api POST /api/v1/auth/opaque/register/start \
    "$(jq -n --arg t "$AXIAM_TENANT_ID" '{tenant_id:$t, registration_request:""}')" -w '\n%{http_code}' | tail -1)"
  [ "$answer" = "404" ] && { echo null; return 0; }
  local _OPAQUE_START; _OPAQUE_START="$(mktemp)"
  record="$(_opaque register "$1" _opaque_register_start)" || {
    echo "[admin] could not build the OPAQUE record: $(cat "$_OPAQUE_START")" >&2
    rm -f "$_OPAQUE_START"
    return 1
  }
  jq -c --arg r "$record" '{opaque_session, registration_record:$r}' "$_OPAQUE_START"
  rm -f "$_OPAQUE_START"
}

admin_login() {
  : "${AXIAM_ISSUER:?set AXIAM_ISSUER in conformance/suite.env}"
  if [ -z "${CURL_CA_BUNDLE:-}" ] && suite_is_local "$(axiam_admin_base)"; then
    CURL_CA_BUNDLE="$(axiam_ca_bundle)"; export CURL_CA_BUNDLE
  fi

  if [ -n "${AXIAM_ADMIN_TOKEN:-}" ]; then
    _ADMIN_MODE="bearer"
    echo "[admin] authenticating with AXIAM_ADMIN_TOKEN (bearer)"
    return 0
  fi

  local user="${AXIAM_ADMIN_USER:?set AXIAM_ADMIN_USER or AXIAM_ADMIN_TOKEN}"
  local slug="${AXIAM_ADMIN_ORG_SLUG:?set AXIAM_ADMIN_ORG_SLUG}"
  local pass="${AXIAM_ADMIN_PASSWORD:-}"
  if [ -z "$pass" ]; then
    read -r -s -p "[admin] password for $user in org $slug: " pass; echo
  fi

  local hdr resp
  _ADMIN_JAR="$(mktemp)"; hdr="$(mktemp)"; resp="$(mktemp)"
  # shellcheck disable=SC2064
  trap "rm -f '$_ADMIN_JAR' '$hdr' '$resp'" EXIT

  # Is OPAQUE in use? Asked with an empty registration request, which names no
  # user: 404 when it is disabled, 400 when it is not (401: no such
  # organization, which the login below reports). Asked first, so that a password
  # never travels to a server that wants OPAQUE.
  local code ke3="" password_login=1
  code=$(_admin_post /api/v1/auth/opaque/register/start \
    "$(jq -n --arg s "$slug" '{org_slug:$s, registration_request:""}')" "$hdr" "$resp")
  case "$code" in
    400|401|404) ;;
    *) echo "[admin] could not start the sign-in: HTTP $code $(head -c 500 "$resp")" >&2; exit 1 ;;
  esac
  if [ "$code" = "400" ]; then
    if ke3="$(_opaque login "$pass" _opaque_login_start)"; then
      password_login=0
      code=$(_admin_post /api/v1/auth/opaque/login/finish \
        "$(jq --arg k "$ke3" '{opaque_session, ke3:$k}' "$resp")" "$hdr" "$resp")
    elif ! jq -e '.mode == "optional"' "$resp" >/dev/null 2>&1; then
      echo "[admin] OPAQUE sign-in failed for $user in org $slug" >&2
      jq -e '.ke2' "$resp" >/dev/null 2>&1 \
        && echo "[admin] wrong password, or the account is unknown, locked or without an OPAQUE record" >&2 \
        || echo "[admin] the server answered: $(head -c 500 "$resp")" >&2
      exit 1
    fi
  fi
  if [ "$password_login" = 1 ]; then
    code=$(_admin_post /api/v1/auth/login \
      "$(jq -n --arg s "$slug" --arg u "$user" --arg p "$pass" \
          '{org_slug:$s, username_or_email:$u, password:$p}')" "$hdr" "$resp")
  fi

  if [ "$code" = "202" ]; then
    # The password was right; the account has a second factor.
    if ! jq -e '.available_methods | index("totp")' "$resp" >/dev/null; then
      echo "[admin] $user has no TOTP factor (methods: $(jq -c '.available_methods' "$resp"))." >&2
      echo "[admin] A passkey needs a browser: enrol TOTP as well, or set AXIAM_ADMIN_TOKEN." >&2
      exit 1
    fi
    local totp=""
    read -r -p "[admin] TOTP code for $user (single-use: not one you already used): " totp || true
    totp="${totp//[[:space:]]/}"
    [ -n "$totp" ] || { echo "[admin] MFA is enabled for $user and no TOTP code was given" >&2; exit 1; }
    code=$(_admin_post /api/v1/auth/mfa/verify \
      "$(jq --arg c "$totp" '{challenge_token, totp_code:$c}' "$resp")" "$hdr" "$resp")
    if [ "$code" != "200" ]; then
      echo "[admin] TOTP code refused with HTTP $code for $user." >&2
      echo "[admin] A code works once: wait for the next one, then retry. Failures count towards the lockout." >&2
      exit 1
    fi
  elif [ "$code" = "403" ] && jq -e '.mfa_setup_required' "$resp" >/dev/null 2>&1; then
    echo "[admin] MFA is mandatory and $user has not enrolled: sign in to the console once to set it up" >&2
    exit 1
  elif [ "$code" != "200" ]; then
    echo "[admin] login failed with HTTP $code for $user in org $slug: $(head -c 500 "$resp")" >&2
    echo "[admin] check AXIAM_ADMIN_ORG_SLUG / AXIAM_ADMIN_USER / AXIAM_ADMIN_PASSWORD" >&2
    exit 1
  fi

  _ADMIN_CSRF=$(grep -i '^x-csrf-token:' "$hdr" | tail -1 | tr -d '\r' | cut -d' ' -f2-)
  [ -n "$_ADMIN_CSRF" ] || { echo "[admin] no X-CSRF-Token on the login response" >&2; exit 1; }
  _ADMIN_MODE="session"
  echo "[admin] signed in as $user (session + CSRF)"

  # --- the tenant this session writes into ---------------------------------
  #
  # AXIAM takes it from the session or from `X-Axiam-Tenant` (axiam_api sends
  # that when AXIAM_TENANT_ID is set), and IGNORES a `?tenant_id=` query. Clients
  # created in another tenant than the harness believes fail much later, as a
  # `401 authentication_failed` at the authorization endpoint, so /auth/me is
  # asked which tenant it really is, before anything is written.
  #
  # With AXIAM_TENANT_ID unset that is the admin's own tenant, usually
  # `organization` rather than `default`: the bootstrap admin is an
  # organization-level principal. The browser automation needs the slug.
  local want="${AXIAM_TENANT_ID:-}" me tid tslug
  me=$(axiam_api GET "/api/v1/auth/me" || true)
  tid=$(jq -r '.user.tenant_id // empty' <<<"$me" 2>/dev/null || true)
  tslug=$(jq -r '.user.tenant_slug // empty' <<<"$me" 2>/dev/null || true)
  if [ -z "$tid" ] || { [ -n "$want" ] && [ "${want,,}" != "$tid" ]; }; then
    echo "[admin] cannot work in tenant ${want:-of the admin}: $me" >&2
    echo "[admin] AXIAM_TENANT_ID must be a tenant of organization $slug, and $user an" >&2
    echo "[admin] organization-level admin. Remove it from suite.local.env to use the tenant of the admin itself." >&2
    exit 1
  fi
  _ADMIN_HOME_TENANT=$(jq -r '.user.principal_tenant_id // empty' <<<"$me")
  AXIAM_TENANT_ID="$tid"
  AXIAM_TENANT_SLUG="$tslug"
  export AXIAM_TENANT_ID AXIAM_TENANT_SLUG
  conf_write_local "AXIAM_TENANT_ID=$tid" "AXIAM_TENANT_SLUG=$tslug"
  echo "[admin] tenant $tid ($tslug)"
}

# axiam_api <METHOD> <path> [json-body [curl-option...]]
axiam_api() {
  local method="$1" path="$2" body="${3:-}"
  local args=(-sS -X "$method" "$(axiam_admin_base)$path" -H "Content-Type: application/json")
  case "$_ADMIN_MODE" in
    bearer)  args+=(-H "Authorization: Bearer $AXIAM_ADMIN_TOKEN") ;;
    session) args+=(-b "$_ADMIN_JAR" -c "$_ADMIN_JAR" -H "X-CSRF-Token: $_ADMIN_CSRF") ;;
    *) echo "[admin] admin_login was not called" >&2; exit 1 ;;
  esac
  [ -n "${AXIAM_TENANT_ID:-}" ] && args+=(-H "X-Axiam-Tenant: $AXIAM_TENANT_ID")
  [ -n "$body" ] && args+=(-d "$body")
  curl "${args[@]}" "${@:4}"
}
