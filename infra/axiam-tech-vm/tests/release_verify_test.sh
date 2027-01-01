#!/usr/bin/env bash
# Tests of what install.sh checks before it deploys a release: the stages
# `checkout` (the tag) and `images` (the cosign signature and the digest pin).
#
#     bash infra/axiam-tech-vm/tests/release_verify_test.sh
#
# Real: install.sh. Faked, so that nothing leaves this machine and nothing needs
# root: git, gpg, docker, jq, cosign, curl, dpkg, sudo, getent, chown, install.
set -euo pipefail

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
T="$(mktemp -d)"
trap 'rm -rf "${T:?}"' EXIT
export T
BIN="$T/bin"
mkdir -p "$BIN" "$T/run" "$T/case"

fake() { # fake <name>: an executable on PATH, its body from stdin
    { printf '#!/usr/bin/env bash\n'; cat; } > "$BIN/$1"
    chmod +x "$BIN/$1"
}
fake getent <<'FAKE'
echo "tester:x:1000:1000::$(cat "$T/home"):/bin/bash"
FAKE
fake sudo <<'FAKE'
while [[ "$1" == -* ]]; do [[ "$1" != -u ]] || shift; shift; done
exec "$@"
FAKE
fake chown </dev/null
fake gpg </dev/null
fake dpkg <<'FAKE'
echo amd64
FAKE
fake install <<'FAKE'
args=()
while (( $# )); do case "$1" in -o|-g) shift 2 ;; *) args+=("$1"); shift ;; esac; done
exec /usr/bin/install "${args[@]}"
FAKE
fake git <<'FAKE'
case "$*" in
    *" verify-tag "*) echo "[GNUPG:] VALIDSIG ABCD" >&2 ;;
    *" cat-file tag "*) printf 'object 1\ntype commit\ntag %s\ntagger t\n\nmessage\ntag v9.9.9\n' "$(cat "$T/object_name")" ;;
    *" checkout "*) echo checkout >> "$(cat "$T/home")/log" ;;
    *" rev-parse "*) echo 0000000 ;;
esac
FAKE
fake docker <<'FAKE'
case "$1 $2" in
    "buildx imagetools") printf '{"digest":"sha256:%s"}\n' "$(printf '%064d' 7)" ;;
    "image inspect") exit 1 ;;
    "pull -q") echo "pull $3" >> "$(cat "$T/home")/log" ;;
esac
FAKE
fake jq <<'FAKE'
sed -E 's/.*"digest":"([^"]*)".*/\1/'
FAKE
fake curl <<'FAKE'
while (( $# )); do [[ "$1" != -o ]] || { cp "$T/cosign.download" "$2"; exit 0; }; shift; done
exit 1
FAKE
cat > "$T/cosign.download" <<'FAKE'
#!/usr/bin/env bash
echo "cosign $*" >> "$(cat "$T/home")/log"
[[ ! -f "$(cat "$T/home")/bad_signature" ]]
FAKE

cp "$SRC/host/install.sh" "$SRC/host/at-rest.sh" "$T/run/"
echo key > "$T/run/release-key.asc"
# No root here, and the checksum of the fake cosign instead of the real one.
cat > "$T/stubs.sh" <<'FAKE'
stage_preflight() { :; }
COSIGN_SHA256_amd64="$(cat "$(cat "$T/home")/pin")"
COSIGN_DIR="$(cat "$T/home")/cosign"
FAKE
awk -v f="$T/stubs.sh" '/^\[\[ \$EUID -eq 0 \]\]/ { next } /^FROM=""; ONLY=/ { print "source \"" f "\"" } { print }' \
    "$T/run/install.sh" > "$T/run/install.test.sh"

fail=0
cases=0
H="" PIN=""
install_env() { # install_env <AXIAM_TAG> <AXIAM_IMAGE_TAG>
    printf 'ACME_EMAIL=a@example.org\nBOOTSTRAP_ADMIN_EMAIL=a@example.org\nAXIAM_TAG=%s\nAXIAM_IMAGE_TAG=%s\nTAG_SIGNING_KEY_FPR=ABCD\n' \
        "$1" "$2" > "$T/run/install.env"
}
new_case() { # a fresh operator home: $H
    cases=$((cases + 1))
    H="$T/case/$cases"
    PIN="$H/axiam-tech/images/1.9.0.yml"
    mkdir -p "$H/axiam/.git"
    : > "$H/log"
    echo "$H" > "$T/home"
    sha256sum "$T/cosign.download" | cut -d' ' -f1 > "$H/pin"
    echo v1.9.0 > "$T/object_name"
    install_env v1.9.0 1.9.0
}
run_stage() { PATH="$BIN:$PATH" SUDO_USER=tester bash "$T/run/install.test.sh" --only "$1" >"$H/out" 2>&1; }
check() { # check <name> <command...>
    local name="$1"; shift
    if "$@"; then echo "ok   $name"; else echo "FAIL $name"; sed 's/^/     /' "$H/out" "$H/log"; fail=1; fi
}
refused() { ! run_stage "$1"; }
no() { ! "$@"; }
count() { [[ "$(grep -cE "$2" "$3" 2>/dev/null)" == "$1" ]]; }
digest="sha256:$(printf '%064d' 7)"
identity=https://github.com/ilpanich/axiam/.github/workflows/release.yml@refs/tags/v1.9.0

new_case
check "a signed release is accepted" run_stage images
check "each image is verified by digest, for this tag's identity" count 2 \
    "^cosign verify ghcr.io/ilpanich/axiam/[a-z]+@$digest --certificate-identity $identity --certificate-oidc-issuer https://token.actions.githubusercontent.com$" "$H/log"
check "what is pulled is the digest" count 2 "^pull ghcr.io/ilpanich/axiam/[a-z]+@$digest$" "$H/log"
check "the digest is pinned for this release" count 2 "image: \"ghcr.io/ilpanich/axiam/[a-z]+:1.9.0@$digest\"" "$PIN"

new_case; touch "$H/bad_signature"
check "a bad signature stops the install" refused images
check "nothing is pulled" no grep -q '^pull' "$H/log"
check "nothing is pinned" test ! -e "$PIN"

new_case; echo 0000 > "$H/pin"
check "a cosign with another checksum stops the install" refused images
check "and is never run" no grep -q '^cosign' "$H/log"

new_case; install_env v1.9.0 1.8.0
check "an image tag that is not the git tag is refused" refused images

new_case
check "the checkout of a tag that names itself goes on" run_stage checkout
new_case; echo v1.8.0 > "$T/object_name"
check "an older signed tag under a new name is refused" refused checkout
check "and is not checked out" no grep -q '^checkout' "$H/log"

(( fail == 0 )) || exit 1
echo "✓ release verification: all checks passed"
