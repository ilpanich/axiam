#!/usr/bin/env bash
# register-user.sh — provision the end user the Basic OP plan authenticates as (W9).
#
# The plan requests `openid profile email address phone`, and several modules
# assert that the claims those scopes cover actually come back. A user without
# a phone number and an address therefore produces results that look like an
# AXIAM defect and are missing test data — which is the most expensive kind of
# false finding, because it sends you into the server.
#
# It takes two APIs to make one user, and that is a fact about AXIAM rather
# than an accident here:
#
#   POST /api/v1/users   creates the account. Its CreateUserRequest carries
#                        username, email and password and nothing else — there
#                        is no phone or address field on it.
#   PATCH /scim/v2/Users SCIM is where W7 put `phoneNumbers` and `addresses`,
#                        so it is the only write path that can set them.
#
# The status update in between is not optional either: a user created over REST
# is PendingVerification and has a 24-hour grace period, after which the login
# this plan depends on starts failing with "account is pending verification" —
# a fixture that works today and breaks tomorrow.
set -euo pipefail

# Read by lib-env.sh's conf_load and lib-admin.sh's axiam_ca_bundle. A comment
# line may not BEGIN with the linter's own name — it is parsed as a directive.
# shellcheck disable=SC2034
HERE="$(cd "$(dirname "$0")/.." && pwd)"
SCRIPTS="$(cd "$(dirname "$0")" && pwd)"

# Sourced from register-clients.sh, the libraries are loaded and the admin is
# signed in already. Loading them again would drop that session and ask for a
# second TOTP code, which AXIAM refuses if it is the one just used.
if [[ -z "${_ADMIN_MODE:-}" ]]; then
  # shellcheck disable=SC1091
  . "$SCRIPTS/lib-env.sh"
  conf_load
  # shellcheck disable=SC1091
  . "$SCRIPTS/lib-admin.sh"
fi

: "${AXIAM_ISSUER:?set AXIAM_ISSUER in conformance/suite.env}"

USER_EMAIL="${CONFORMANCE_USER:-conformance-user@axiam.dev}"
USER_NAME="${USER_EMAIL%%@*}"
USER_PASS="${CONFORMANCE_USER_PASSWORD:-}"
if [[ -z "$USER_PASS" ]]; then
  # Generated rather than defaulted to a literal: this account can complete an
  # authorization and mint tokens, and a password committed in a repository is
  # one somebody eventually points at something that matters. It is written
  # back into suite.local.env, which is gitignored for exactly this reason.
  USER_PASS="Conf-$(openssl rand -hex 12)!aA1"
fi

if [[ -z "${_ADMIN_MODE:-}" ]]; then admin_login; fi
# A session discovers it; a bearer cannot, so there it must be configured.
: "${AXIAM_TENANT_ID:?set AXIAM_TENANT_ID in conformance/suite.local.env}"

TENANT_QS="?tenant_id=${AXIAM_TENANT_ID}"

echo "[register-user] creating $USER_EMAIL"
# Where OPAQUE is required, a user created without a record could never sign in.
OPAQUE_RECORD="$(opaque_enrollment "$USER_PASS")"
RESP=$(axiam_api POST "/api/v1/users$TENANT_QS" "$(jq -n \
  --arg u "$USER_NAME" --arg e "$USER_EMAIL" --arg p "$USER_PASS" --argjson o "$OPAQUE_RECORD" \
  '{username: $u, email: $e, password: $p} + (if $o then {opaque: $o} else {} end)')")
USER_ID=$(jq -r '.id // empty' <<<"$RESP")

if [[ -z "$USER_ID" ]]; then
  # Re-running the registrar must not be a hard error: iterating on a plan
  # means running this repeatedly, and the account outlives the iteration.
  USER_ID=$(axiam_api GET "/api/v1/users$TENANT_QS&search=$USER_NAME" \
    | jq -r --arg e "$USER_EMAIL" '(.items // .) | map(select(.email == $e)) | .[0].id // empty')
  [[ -n "$USER_ID" ]] || { echo "[register-user] could not create or find the user: $RESP" >&2; exit 1; }
  echo "[register-user]   already existed: $USER_ID"
else
  echo "[register-user]   created: $USER_ID"
fi

echo "[register-user] activating (a REST-created user is PendingVerification)"
axiam_api PUT "/api/v1/users/$USER_ID$TENANT_QS" '{"status":"Active"}' >/dev/null

# --- SCIM in a tenant that is not the admin's own ---------------------------
#
# /scim/v2 does not apply an organization-level admin's grants in another tenant
# (`403 no roles assigned`), so there a throwaway principal of that tenant does
# it, as docs/api/scim-provisioning.md prescribes: a user whose only role holds
# only `scim:provision`, with a one-day provisioning token. scim_end deletes the
# user, and the token with it, and the role.
SCIM_TOKEN="" SCIM_USER="" SCIM_ROLE=""

scim_begin() {
  [[ -n "$_ADMIN_HOME_TENANT" ]] && [[ "$_ADMIN_HOME_TENANT" != "$AXIAM_TENANT_ID" ]] || return 0
  local name permission password record resp
  name="conformance-scim-$(openssl rand -hex 4)"
  password="Scim-$(openssl rand -hex 12)!aA1"
  record="$(opaque_enrollment "$password")" || return 1
  resp=$(axiam_api POST /api/v1/users "$(jq -n --arg n "$name" --arg p "$password" --argjson o "$record" \
    '{username: $n, email: "\($n)@axiam.dev", password: $p} + (if $o then {opaque: $o} else {} end)')")
  SCIM_USER=$(jq -r '.id // empty' <<<"$resp")
  [[ -n "$SCIM_USER" ]] || { echo "[register-user] no provisioning user: $resp" >&2; return 1; }
  axiam_api PUT "/api/v1/users/$SCIM_USER" '{"status":"Active"}' >/dev/null
  resp=$(axiam_api POST /api/v1/roles "$(jq -n --arg n "$name" \
    '{name: $n, description: "conformance registrar, temporary", is_global: true}')")
  SCIM_ROLE=$(jq -r '.id // empty' <<<"$resp")
  [[ -n "$SCIM_ROLE" ]] || { echo "[register-user] no provisioning role: $resp" >&2; return 1; }
  permission=$(axiam_api GET "/api/v1/permissions?offset=0&limit=200&search=scim:provision" \
    | jq -r '.items[] | select(.action == "scim:provision") | .id')
  axiam_api POST "/api/v1/roles/$SCIM_ROLE/permissions" "$(jq -n --arg p "$permission" '{permission_id: $p}')"
  axiam_api POST "/api/v1/roles/$SCIM_ROLE/users" "$(jq -n --arg u "$SCIM_USER" '{user_id: $u}')"
  resp=$(axiam_api POST /api/v1/scim-tokens "$(jq -n --arg n "$name" --arg u "$SCIM_USER" \
    '{name: $n, user_id: $u, expires_in_days: 1}')")
  SCIM_TOKEN=$(jq -r '.provisioning_token // empty' <<<"$resp")
  [[ -n "$SCIM_TOKEN" ]] || { echo "[register-user] no provisioning token: $resp" >&2; return 1; }
}

scim_end() {
  local path
  for path in ${SCIM_USER:+"users/$SCIM_USER"} ${SCIM_ROLE:+"roles/$SCIM_ROLE"}; do
    [[ "$(axiam_api DELETE "/api/v1/$path" "" -o /dev/null -w '%{http_code}')" = 204 ]] \
      || echo "[register-user] WARNING: could not delete the temporary $path; delete it in the console" >&2
  done
}

# scim_api <METHOD> <path> [json-body] — the token goes through a pipe, not argv.
scim_api() {
  [[ -n "$SCIM_TOKEN" ]] || { axiam_api "$@"; return; }
  curl -sS -X "$1" "$(axiam_admin_base)$2" -H 'Content-Type: application/json' \
    -H @<(printf 'Authorization: Bearer %s\n' "$SCIM_TOKEN") ${3:+-d "$3"}
}

echo "[register-user] setting name, phone and address over SCIM"
scim_begin || { scim_end; exit 1; }
SCIM=$(scim_api PATCH "/scim/v2/Users/$USER_ID$TENANT_QS" "$(jq -n '{
  schemas: ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
  Operations: [
    { op: "replace", path: "name.givenName", value: "Conformance" },
    { op: "replace", path: "name.familyName", value: "Tester" },
    { op: "replace", path: "name.formatted", value: "Conformance Tester" },
    { op: "replace", path: "phoneNumbers",
      value: [ { value: "+1 555 0100", type: "mobile", primary: true } ] },
    { op: "replace", path: "addresses",
      value: [ {
        formatted: "742 Evergreen Terrace\nSpringfield, IL 62704\nUS",
        streetAddress: "742 Evergreen Terrace",
        locality: "Springfield",
        region: "IL",
        postalCode: "62704",
        country: "US",
        type: "home",
        primary: true
      } ] }
  ]
}')") || true
VERIFY=$(scim_api GET "/scim/v2/Users/$USER_ID$TENANT_QS") || true
scim_end
if ! jq -e '.id' >/dev/null 2>&1 <<<"$SCIM"; then
  echo "[register-user] SCIM patch did not return a user resource:" >&2
  echo "$SCIM" >&2
  exit 1
fi

# Read the values back, because the check above cannot tell success from
# failure and the line below claims success.
#
# It once matched a `200 OK` echoing the unchanged user, which
# is what AXIAM returned while `user_patch_is_noop` treated a phone-and-address
# PATCH as a no-op. The script printed "is Active with a phone number and an
# address" for a user who had neither, and the conformance modules that
# depended on it reported an AXIAM defect in the release gates instead.
#
# A separate GET rather than reading the PATCH response: it is the stored state
# these tests actually depend on, and only a read-back can distinguish "written"
# from "echoed".
GOT_PHONE=$(jq -r '.phoneNumbers[0].value // empty' <<<"$VERIFY")
GOT_ADDRESS=$(jq -r '.addresses[0].formatted // .addresses[0].streetAddress // empty' <<<"$VERIFY")
GOT_NAME=$(jq -r '.name.formatted // empty' <<<"$VERIFY")
if [[ -z "$GOT_NAME" ]]; then
  # `oidcc-claims-essential` asks for `name` as an ESSENTIAL claim, and
  # UserInfo can only release what SCIM provisioned into metadata.scim.
  echo "[register-user] SCIM stored no name.formatted — oidcc-claims-essential needs it" >&2
  exit 1
fi
if [[ -z "$GOT_PHONE" ]] || [[ -z "$GOT_ADDRESS" ]]; then
  echo "[register-user] the SCIM patch reported success and stored nothing." >&2
  echo "[register-user]   phoneNumbers: ${GOT_PHONE:-<absent>}" >&2
  echo "[register-user]   addresses:    ${GOT_ADDRESS:-<absent>}" >&2
  echo "[register-user] oidcc-scope-address, -phone and -all cannot pass without these." >&2
  exit 1
fi

# ---------------------------------------------------------------------------
# The rest of the OIDC Core §5.1 `profile` claims.
# ---------------------------------------------------------------------------
#
# `oidcc-scope-profile` and `oidcc-scope-all` check UserInfo against the FULL
# fifteen claims the `profile` scope promises, and warn listing every one that
# is missing. SCIM's core schema has no `website`, `gender` or `birthdate`, and
# AXIAM's SCIM PATCH does not yet accept `nickName`, `profileUrl`, `photos`,
# `timezone`, `locale` or `name.middleName` — so all of them are provisioned
# through the admin API into `metadata.oidc`, which
# `axiam_core::models::user::ProfileClaims` reads as the fallback for every
# claim. SCIM still wins wherever SCIM holds a value; nothing set above is
# overwritten here.
#
# Read-modify-write rather than a bare PUT: `metadata` is replaced wholesale by
# the update endpoint, so writing only the `oidc` bucket would delete the
# `scim` one the block above just filled — taking the name, phone and address
# with it.
echo "[register-user] provisioning the remaining profile claims into metadata.oidc"
CURRENT_META=$(axiam_api GET "/api/v1/users/$USER_ID$TENANT_QS" | jq -c '.metadata // {}')
MERGED_META=$(jq -c --argjson cur "$CURRENT_META" -n '$cur + {
  oidc: {
    middle_name: "Quality",
    nickname:    "Connie",
    profile:     "https://conformance.example/profile/connie",
    picture:     "https://conformance.example/profile/connie.png",
    website:     "https://conformance.example/",
    gender:      "other",
    birthdate:   "1990-07-04",
    zoneinfo:    "Europe/Rome",
    locale:      "en-GB"
  }
}')
axiam_api PUT "/api/v1/users/$USER_ID$TENANT_QS" \
  "$(jq -nc --argjson m "$MERGED_META" '{metadata: $m}')" >/dev/null

# Read back, for the reason the SCIM block reads back: a 200 that echoed the
# unchanged user is indistinguishable from a write, and the line below claims
# a write happened.
PROFILE_VERIFY=$(axiam_api GET "/api/v1/users/$USER_ID$TENANT_QS")
MISSING=""
for claim in middle_name nickname profile picture website gender birthdate zoneinfo locale; do
  got=$(jq -r --arg c "$claim" '.metadata.oidc[$c] // empty' <<<"$PROFILE_VERIFY")
  [[ -z "$got" ]] && MISSING="$MISSING $claim"
done
# The SCIM bucket must have survived the wholesale metadata replacement.
STILL_NAMED=$(jq -r '.metadata.scim.formatted // empty' <<<"$PROFILE_VERIFY")
if [[ -n "$MISSING" ]] || [[ -z "$STILL_NAMED" ]]; then
  echo "[register-user] the profile-claim write did not stick." >&2
  [[ -n "$MISSING" ]] && echo "[register-user]   missing:$MISSING" >&2
  [[ -z "$STILL_NAMED" ]] && echo "[register-user]   metadata.scim.formatted was lost in the merge" >&2
  echo "[register-user] oidcc-scope-profile and -scope-all cannot pass without these." >&2
  exit 1
fi

conf_write_local "CONFORMANCE_USER=$USER_EMAIL" "CONFORMANCE_USER_PASSWORD=$USER_PASS"

echo "[register-user] $USER_EMAIL is Active with the full profile, a phone number and an address"
