#!/usr/bin/env bash
# OpenTofu state encryption, turned on the way encryption.tofu says, against a
# stage with no provider: plaintext state, migration, enforced.
#
#     TOFU=/path/to/tofu bash infra/rpi5-k3s/tests/state_encryption_test.sh
set -euo pipefail

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/../tofu" && pwd)"
TOFU="${TOFU:-tofu}"
T="$(mktemp -d)"
trap 'rm -rf "${T:?}"' EXIT

cat > "$T/main.tf" <<'TF'
resource "terraform_data" "secret" {
  input = "state-secret-marker"
}
TF
cd "$T"
unset TF_VAR_state_passphrase
fail() { echo "FAIL $*"; cat "$T/out"; exit 1; }
tofu_ok() { "$TOFU" "$@" -no-color >"$T/out" 2>&1 || fail "tofu $*"; }
link() { ln -sf "$SRC/$1" "$T/encryption.tofu"; }
plain() { grep -q state-secret-marker terraform.tfstate; }
# As run.sh does it: a saved plan, then apply that file.
cycle() {
    tofu_ok plan -input=false -out=plan.bin
    ! grep -qa state-secret-marker plan.bin || [[ "${1:-}" == plain ]] || fail "the plan file is plaintext"
    tofu_ok apply -input=false plan.bin
}

tofu_ok init -input=false
cycle plain
plain || fail "the state without encryption should be plaintext"
echo "ok   without the link the state is plaintext"

export TF_VAR_state_passphrase=a-test-passphrase-of-enough-length
link encryption-migrate.tofu
[[ -f encryption.tofu ]] || fail "there is no encryption-migrate.tofu"
tofu_ok init -input=false
cycle
! plain || fail "the state is still plaintext after the migration"
echo "ok   the migration encrypts an existing plaintext state"

link encryption.tofu
cycle
! plain || fail "the state is plaintext under enforced encryption"
tofu_ok state list
grep -qx terraform_data.secret "$T/out" || fail "the encrypted state does not read back"
echo "ok   enforced: the state and the plan are ciphertext, and read back"

if [[ -f terraform.tfstate.backup ]] && grep -q state-secret-marker terraform.tfstate.backup; then
    echo "note a plaintext terraform.tfstate.backup remains, as encryption.tofu says"
fi

rm -rf .terraform terraform.tfstate terraform.tfstate.backup plan.bin
tofu_ok init -input=false
cycle
! plain || fail "a new state is plaintext under enforced encryption"
echo "ok   a new stage is encrypted from the first apply"

unset TF_VAR_state_passphrase
! "$TOFU" plan -input=false -no-color >"$T/out" 2>&1 || fail "planned without the passphrase"
! grep -q 'OPENTOFU CRASH' "$T/out" || fail "tofu crashed"
echo "ok   without the passphrase nothing runs"
# run.sh says so before it touches anything.
cp -a "$SRC/.." "$T/pi"
ln -sfn ../encryption.tofu "$T/pi/tofu/10-platform/encryption.tofu"
! PATH="$(dirname "$(command -v "$TOFU")"):$PATH" AXIAM_TOFU_STATE_DIR="$T/state" \
    bash "$T/pi/run.sh" 10-platform plan >"$T/out" 2>&1 || fail "run.sh went on without the passphrase"
grep -q 'TF_VAR_state_passphrase' "$T/out" || fail "run.sh does not name the passphrase"
echo "ok   run.sh refuses a linked stage without the passphrase"
echo "✓ state encryption: all checks passed"
