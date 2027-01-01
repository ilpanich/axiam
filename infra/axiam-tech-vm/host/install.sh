#!/usr/bin/env bash
# install.sh: everything between `tofu apply` and a running, verified AXIAM on
# the axiam.tech VM, with Let's Encrypt (runbook §7.2) and a Shamir 5/3 Vault.
#
# Run it from your PC with `infra/axiam-tech-vm/run.sh install`, which copies
# this directory to the VM and runs it there under sudo. Idempotent: every
# stage checks what is already done, so re-running it after a failure resumes
# where it stopped. Interactive once: the Vault shares are shown on first run.
#
#   sudo ./install.sh                  all stages
#   sudo ./install.sh --from <stage>   resume at a stage (names below)
#   sudo ./install.sh --only <stage>   one stage
#   sudo ./install.sh --from <stage> --until <stage>   a range, both included
#
# Stages: preflight base docker caddy checkout images cert edge config stack units verify
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STAGES=(preflight base docker caddy checkout images cert edge config stack units verify)

say()  { printf '\n\033[1m→ %s\033[0m\n' "$*"; }
ok()   { printf '✓ %s\n' "$*"; }
warn() { printf '! %s\n' "$*" >&2; }
die()  { printf '✗ %s\n' "$*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "Run with sudo: sudo $0 $*"
OPERATOR="${SUDO_USER:-ubuntu}"
[[ "$OPERATOR" != root ]] || die "Run through sudo from the operator account (ubuntu), not as root."
OP_HOME="$(getent passwd "$OPERATOR" | cut -d: -f6)"
as_op() { sudo -u "$OPERATOR" -H "$@"; }

[[ -f "$HERE/install.env" ]] || die "No install.env next to install.sh (copy install.env.example)."
# shellcheck source=/dev/null
source "$HERE/install.env"
: "${ACME_EMAIL:?install.env: ACME_EMAIL is required}"
: "${BOOTSTRAP_ADMIN_EMAIL:?install.env: BOOTSTRAP_ADMIN_EMAIL is required}"
: "${AXIAM_TAG:?install.env: AXIAM_TAG is required}"
: "${AXIAM_IMAGE_TAG:?install.env: AXIAM_IMAGE_TAG is required}"
ISSUER_HOST="${ISSUER_HOST:-id.axiam.tech}"
APEX_HOST="${APEX_HOST:-axiam.tech}"
WEBAUTHN_RP_ID="${WEBAUTHN_RP_ID:-axiam.tech}"
REDIRECT_APEX_TO="${REDIRECT_APEX_TO:-https://ilpanich.github.io/axiam/}"
MTLS_PORT="${MTLS_PORT:-8443}"
SWAP_GB="${SWAP_GB:-2}"
# Optional server settings: empty means the server's own default (compose.override.yml.tmpl).
DEPLOYMENT_OPERATORS="${DEPLOYMENT_OPERATORS:-}"
PASSWORD_HASH_1_7_COMPAT="${PASSWORD_HASH_1_7_COMPAT:-}"
AMQP_AUTHZ_REPLY_QUEUES="${AMQP_AUTHZ_REPLY_QUEUES:-}"
JWT_PREVIOUS_KEYS_UNTIL="${JWT_PREVIOUS_KEYS_UNTIL:-}"
AXIAM_DIR="$OP_HOME/axiam"
CONF_DIR="$OP_HOME/axiam-tech"
# shellcheck source-path=SCRIPTDIR source=at-rest.sh
source "$HERE/at-rest.sh"
# The form of the values AXIAM encrypts itself. Empty keeps what the VM has: a
# line lost from install.env must not switch a VM back.
AT_REST_FORMAT="${AT_REST_FORMAT:-$(at_rest_configured "$CONF_DIR")}"
HOSTS=("$ISSUER_HOST" "$APEX_HOST" "www.$APEX_HOST")
export DEBIAN_FRONTEND=noninteractive

render() { # render <template> <dest>: replace @VAR@ placeholders
    sed -e "s|@ISSUER_HOST@|$ISSUER_HOST|g" -e "s|@APEX_HOST@|$APEX_HOST|g" \
        -e "s|@REDIRECT_APEX_TO@|$REDIRECT_APEX_TO|g" -e "s|@MTLS_PORT@|$MTLS_PORT|g" \
        -e "s|@AXIAM_DIR@|$AXIAM_DIR|g" \
        -e "s|@DEPLOYMENT_OPERATORS@|$DEPLOYMENT_OPERATORS|g" \
        -e "s|@PASSWORD_HASH_1_7_COMPAT@|$PASSWORD_HASH_1_7_COMPAT|g" \
        -e "s|@AMQP_AUTHZ_REPLY_QUEUES@|$AMQP_AUTHZ_REPLY_QUEUES|g" \
        -e "s|@JWT_PREVIOUS_KEYS_UNTIL@|$JWT_PREVIOUS_KEYS_UNTIL|g" \
        -e "s|@AT_REST_FORMAT@|$AT_REST_FORMAT|g" \
        -e '/: ""  # optional$/d' "$1" > "$2"
}

# From 1.10 on the server gives a new database envelope_only by itself. Here it is
# written down, so that at_rest_guard and axiam-tech-data know of it.
settle_at_rest_format() {
    [[ -z "$AT_REST_FORMAT" ]] && at_rest_default_new "$AXIAM_IMAGE_TAG" || return 0
    local volumes
    volumes="$(docker volume ls -q)" || die "Docker does not answer. Nothing was changed."
    grep -qx docker_surrealdb-data <<<"$volumes" || AT_REST_FORMAT=envelope_only
}

# envelope_only refuses every value in the 1.8 form, so a VM moves to it only
# when none is left. One without a database has none.
check_envelope_only() {
    [[ "$AT_REST_FORMAT" == envelope_only && "$(at_rest_configured "$CONF_DIR")" != envelope_only ]] || return 0
    local volumes
    volumes="$(docker volume ls -q)" || die "Docker does not answer. Nothing was changed."
    grep -qx docker_surrealdb-data <<<"$volumes" || return 0
    as_op bash "$HERE/axiam-tech-data" format left new \
        || die "AT_REST_FORMAT=envelope_only: the VM may still hold values in the 1.8 form (above), which would stop working. Nothing was changed.
  Set AT_REST_FORMAT=\"envelope\" in host/install.env and run ./run.sh upgrade --encrypt-new-format.
  When it reports that none is left, set envelope_only again."
}

# A value the server refuses would stop it at start, after the database has been
# migrated. So the same rules are applied here, before anything changes.
check_optional_settings() {
    at_rest_check "$AT_REST_FORMAT" "$AXIAM_IMAGE_TAG" || die "install.env: fix AT_REST_FORMAT. Nothing was changed."
    python3 - "$DEPLOYMENT_OPERATORS" "$PASSWORD_HASH_1_7_COMPAT" "$AMQP_AUTHZ_REPLY_QUEUES" "$JWT_PREVIOUS_KEYS_UNTIL" <<'PY' || die "install.env: fix the setting named above. Nothing was changed."
import datetime, re, sys, uuid
operators, compat, queues, until = sys.argv[1:]
if until:
    try:
        ok = (re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?(Z|[+-]\d\d:\d\d)", until)
              and datetime.datetime.fromisoformat(until))
    except ValueError:
        ok = None
    if not ok:
        sys.exit(f"JWT_PREVIOUS_KEYS_UNTIL: {until!r} is not an RFC 3339 time such as 2030-01-31T12:00:00Z")
if operators:
    for entry in operators.split(","):
        if not re.fullmatch(r"\s*[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\s*", entry) or uuid.UUID(entry.strip()).int == 0:
            sys.exit(f"DEPLOYMENT_OPERATORS: {entry!r} is not a user ID; it takes user IDs separated by commas")
if compat not in ("", "true", "false"):
    sys.exit(f"PASSWORD_HASH_1_7_COMPAT: {compat!r} is neither true nor false")
for entry in filter(None, map(str.strip, queues.split(","))):
    name = entry.removesuffix("*")
    prefix = name != entry
    if (not re.fullmatch(r"[A-Za-z0-9_.:-]+", name) or (prefix and len(name) < 4)
            or any(name.startswith(r) or (prefix and r.startswith(name)) for r in ("axiam.", "amq."))):
        sys.exit(f"AMQP_AUTHZ_REPLY_QUEUES: {entry!r} is not a queue name the server accepts")
PY
}

# ── preflight ───────────────────────────────────────────────────────────────
stage_preflight() {
    say "Preflight"
    # shellcheck source=/dev/null
    . /etc/os-release
    [[ "$ID" == ubuntu && "$VERSION_ID" == 24.04 ]] || warn "Tested on Ubuntu 24.04; this is $PRETTY_NAME."
    # The public address sits on the interface itself (Infomaniak ext-net1).
    local mine got
    mine="$(ip -4 -o addr show scope global | awk '{split($4,a,"/"); print a[1]}' | tr '\n' ' ')"
    for h in "${HOSTS[@]}"; do
        got="$(getent ahostsv4 "$h" | awk 'NR==1{print $1}')"
        [[ -n "$got" && " $mine " == *" $got "* ]] \
            || die "$h resolves to '${got:-nothing}', not this VM ($mine). Run ./run.sh dns apply and wait for propagation."
    done
    ok "DNS: ${HOSTS[*]} → $got"
    # ahostsv6 also lists v4-mapped addresses (::ffff:…); only a real AAAA counts.
    if getent ahostsv6 "$ISSUER_HOST" | awk '{print $1}' | grep -v '^::ffff:' | grep -q ':'; then
        die "$ISSUER_HOST has an AAAA record; remove it (runbook §1.4)."
    fi
    ok "DNS: no AAAA on $ISSUER_HOST"
    [[ "$WEBAUTHN_RP_ID" == "$APEX_HOST" || "$ISSUER_HOST" == *".$WEBAUTHN_RP_ID" || "$ISSUER_HOST" == "$WEBAUTHN_RP_ID" ]] \
        || die "WEBAUTHN_RP_ID ($WEBAUTHN_RP_ID) must be $ISSUER_HOST or a parent domain of it."
    [[ -n "${TAG_SIGNING_KEY_FPR:-}" && -s "$HERE/release-key.asc" ]] \
        || die "No release signing key (TAG_SIGNING_KEY_FPR in install.env; run.sh exports it as release-key.asc)."
    check_optional_settings
}

# ── base system (runbook §8.1) ──────────────────────────────────────────────
stage_base() {
    say "Base system"
    timedatectl set-timezone UTC
    apt-get update -q
    apt-get -y -q full-upgrade
    apt-get install -y -q git curl jq python3 openssl gnupg certbot unattended-upgrades \
        debian-keyring debian-archive-keyring apt-transport-https dnsutils netcat-openbsd
    if ! swapon --show=NAME --noheadings | grep -q /swapfile; then
        fallocate -l "${SWAP_GB}G" /swapfile && chmod 600 /swapfile && mkswap /swapfile >/dev/null && swapon /swapfile
        grep -q '^/swapfile ' /etc/fstab || echo '/swapfile none swap sw 0 0' >> /etc/fstab
    fi
    echo 'vm.swappiness=10' > /etc/sysctl.d/90-swappiness.conf && sysctl --system >/dev/null
    # Security updates stay on; no automatic reboot and no Docker restart, because
    # either one restarts Vault, which comes back SEALED (runbook §8.1).
    cat > /etc/apt/apt.conf.d/52axiam-unattended <<'APT'
Unattended-Upgrade::Automatic-Reboot "false";
Unattended-Upgrade::Package-Blacklist { "docker-ce"; "docker-ce-cli"; "containerd.io"; "docker-compose-plugin"; "docker-buildx-plugin"; };
APT
    mkdir -p /etc/needrestart/conf.d
    # shellcheck disable=SC2016  # Perl, not shell
    printf '$nrconf{override_rc} = { qr(^docker) => 0, qr(^containerd) => 0 };\n' > /etc/needrestart/conf.d/axiam.conf
    systemctl enable --now unattended-upgrades >/dev/null 2>&1 || true
    ok "Base system, ${SWAP_GB} GB swap, unattended security upgrades (no reboot, no Docker restart)"
}

# ── Docker Engine (runbook §8.2) ────────────────────────────────────────────
stage_docker() {
    say "Docker Engine"
    if [[ ! -f /etc/apt/sources.list.d/docker.list ]]; then
        install -m 0755 -d /etc/apt/keyrings
        curl -fsSL --proto '=https' --tlsv1.2 https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
        # shellcheck source=/dev/null
        echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu $(. /etc/os-release && echo "$VERSION_CODENAME") stable" \
            > /etc/apt/sources.list.d/docker.list
        apt-get update -q
    fi
    apt-get install -y -q docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
    local want='{ "log-driver": "local", "log-opts": { "max-size": "20m", "max-file": "5" } }'
    if [[ "$(cat /etc/docker/daemon.json 2>/dev/null)" != "$want" ]]; then
        echo "$want" > /etc/docker/daemon.json
        # Safe only here: before the stack exists, a Docker restart seals nothing.
        if docker ps -q --filter name=axiam-vault | grep -q .; then
            warn "daemon.json changed but Vault is running: restart Docker in a maintenance window (it seals Vault)."
        else
            systemctl restart docker
        fi
    fi
    usermod -aG docker "$OPERATOR"
    ok "$(docker --version), $(docker compose version | head -1)"
}

# ── Caddy (runbook §8.3) ────────────────────────────────────────────────────
stage_caddy() {
    say "Caddy"
    if [[ ! -f /etc/apt/sources.list.d/caddy-stable.list ]]; then
        curl -1sLf --proto '=https' --tlsv1.2 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' | gpg --batch --yes --dearmor -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
        curl -1sLf --proto '=https' --tlsv1.2 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' > /etc/apt/sources.list.d/caddy-stable.list
        apt-get update -q
    fi
    if ! dpkg -s caddy >/dev/null 2>&1; then
        apt-get install -y -q caddy
        # The package starts Caddy with its default site on :80; certbot needs :80 first.
        [[ -s /etc/axiam/tls/fullchain.pem ]] || systemctl stop caddy
    fi
    local v; v="$(caddy version | grep -oE '^v[0-9]+\.[0-9]+' | tr -d v)"
    python3 -c "import sys; sys.exit(0 if tuple(map(int,'$v'.split('.'))) >= (2,10) else 1)" \
        || die "Caddy $v < 2.10: no X25519MLKEM768."
    ok "Caddy $(caddy version | cut -d' ' -f1)"
}

# ── certificate: Let's Encrypt (runbook §7.2, §7.3) ─────────────────────────
stage_cert() {
    say "TLS certificate (Let's Encrypt, ECDSA P-384)"
    render "$HERE/axiam-install-cert" /usr/local/sbin/axiam-install-cert
    chmod 0700 /usr/local/sbin/axiam-install-cert
    install -d -m 0755 /var/www/certbot /etc/axiam/tls
    # The operator owns .secrets (axiam-tech-up writes there); only the TLS
    # directory inside it belongs to the server's uid.
    install -d -o "$OPERATOR" -g "$OPERATOR" -m 0700 "$AXIAM_DIR/docker/.secrets"

    local live="/etc/letsencrypt/live/$ISSUER_HOST"
    if [[ ! -s "$live/fullchain.pem" ]]; then
        # Caddy cannot start without a certificate, so the first issuance uses
        # certbot's own listener on :80; renewals switch to Caddy's webroot (edge).
        systemctl stop caddy 2>/dev/null || true
        certbot certonly --standalone --non-interactive --agree-tos --no-eff-email \
            -m "$ACME_EMAIL" --key-type ecdsa --elliptic-curve secp384r1 \
            --cert-name "$ISSUER_HOST" -d "$ISSUER_HOST" -d "$APEX_HOST" -d "www.$APEX_HOST"
    fi
    install -d -m 0755 /etc/letsencrypt/renewal-hooks/deploy
    cat > /etc/letsencrypt/renewal-hooks/deploy/axiam.sh <<'HOOK'
#!/usr/bin/env bash
# certbot sets RENEWED_LINEAGE to /etc/letsencrypt/live/<name>.
set -euo pipefail
exec /usr/local/sbin/axiam-install-cert "$RENEWED_LINEAGE/fullchain.pem" "$RENEWED_LINEAGE/privkey.pem"
HOOK
    chmod 0700 /etc/letsencrypt/renewal-hooks/deploy/axiam.sh
    /usr/local/sbin/axiam-install-cert "$live/fullchain.pem" "$live/privkey.pem"
    ok "Leaf installed: $(openssl x509 -in /etc/axiam/tls/fullchain.pem -noout -subject -enddate | tr '\n' ' ')"
}

# ── edge: Caddyfile, webroot renewals, dry run (runbook §8.4, §7.2) ─────────
stage_edge() {
    say "Caddy configuration"
    render "$HERE/Caddyfile.tmpl" /etc/caddy/Caddyfile
    # Validate AS the service user: validating as root proves nothing about
    # files only root can read, which is how a root-only key slipped through.
    sudo -u caddy caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile >/dev/null 2>&1 \
        || { sudo -u caddy caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile 2>&1 | grep -i error >&2
             die "The Caddyfile does not load as user caddy (above)."; }
    systemctl enable caddy >/dev/null 2>&1
    systemctl restart caddy
    systemctl is-active --quiet caddy || die "Caddy is not running: journalctl -u caddy -n 30"

    # Prove the ACME webroot is served for every name before asking Let's
    # Encrypt anything: a failed validation costs rate limit and says little.
    local probe="axiam-selftest-$RANDOM$RANDOM" h got
    install -d -m 0755 /var/www/certbot/.well-known/acme-challenge
    echo "$probe" > "/var/www/certbot/.well-known/acme-challenge/$probe"
    chmod 0644 "/var/www/certbot/.well-known/acme-challenge/$probe"
    for h in "${HOSTS[@]}"; do
        got="$(curl -fsS --noproxy '*' --max-time 5 --resolve "$h:80:127.0.0.1" "http://$h/.well-known/acme-challenge/$probe" 2>&1 || true)"
        [[ "$got" == "$probe" ]] || { rm -f "/var/www/certbot/.well-known/acme-challenge/$probe"
            die "Caddy does not serve the ACME webroot for $h (got: ${got:0:120})."; }
    done
    rm -f "/var/www/certbot/.well-known/acme-challenge/$probe"
    ok "Caddy serves the ACME webroot for ${HOSTS[*]}"

    local conf="/etc/letsencrypt/renewal/$ISSUER_HOST.conf"
    if grep -q '^authenticator = standalone' "$conf"; then
        sed -i -e 's/^authenticator = standalone/authenticator = webroot/' \
               -e '/^\[renewalparams\]/a webroot_path = /var/www/certbot,' "$conf"
        grep -q '^\[\[webroot_map\]\]' "$conf" || printf '[[webroot_map]]\n%s = /var/www/certbot\n%s = /var/www/certbot\nwww.%s = /var/www/certbot\n' \
            "$ISSUER_HOST" "$APEX_HOST" "$APEX_HOST" >> "$conf"
    fi
    if ! certbot renew --dry-run --cert-name "$ISSUER_HOST" -q; then
        grep -E 'Type:|Detail:|Domain:' /var/log/letsencrypt/letsencrypt.log | tail -6 >&2 || true
        die "The dry-run renewal failed (details above, full log: /var/log/letsencrypt/letsencrypt.log)."
    fi
    ok "Renewal through Caddy's webroot works (dry run); certbot.timer: $(systemctl is-enabled certbot.timer 2>/dev/null || echo snap)"
}

# ── checkout at a verified release tag (runbook §9.1) ───────────────────────
stage_checkout() {
    say "AXIAM $AXIAM_TAG"
    [[ -d "$AXIAM_DIR/.git" ]] || as_op git clone -q https://github.com/ilpanich/axiam.git "$AXIAM_DIR"
    as_op git -C "$AXIAM_DIR" fetch -q --force origin "refs/tags/$AXIAM_TAG:refs/tags/$AXIAM_TAG"
    as_op gpg --batch -q --import "$HERE/release-key.asc"
    local fpr; fpr="$(tr -d ' ' <<<"$TAG_SIGNING_KEY_FPR" | tr a-f A-F)"
    as_op git -C "$AXIAM_DIR" verify-tag --raw "$AXIAM_TAG" 2>&1 | grep -q "VALIDSIG $fpr" \
        || die "Tag $AXIAM_TAG is not signed by $fpr. Nothing was deployed."
    # The signature covers the tag object and the name in it, not the ref that
    # points at it: an older signed tag under a newer name passes verify-tag.
    [[ "$(as_op git -C "$AXIAM_DIR" cat-file tag "$AXIAM_TAG" | sed -n 's/^tag //p;/^$/q')" == "$AXIAM_TAG" ]] \
        || die "The signed tag object under $AXIAM_TAG names another tag. Nothing was deployed."
    as_op git -C "$AXIAM_DIR" -c advice.detachedHead=false checkout -q --detach "$AXIAM_TAG"
    ok "Checked out $AXIAM_TAG ($(as_op git -C "$AXIAM_DIR" rev-parse --short HEAD)), signature verified"
}

# ── images: verified, then pulled before anything is stopped (UPGRADE.md) ───
# The signer of the release's images: cosign-installer of release.yml installs
# the same version. SHA-256 from the release's cosign_checksums.txt.
COSIGN_VERSION=v3.1.5
# shellcheck disable=SC2034  # read through ${!want}
COSIGN_SHA256_amd64=912502def4baf810eaf36b210a4f51e1da214f9f6d664e2a9a2154cfc67ee0d6
# shellcheck disable=SC2034
COSIGN_SHA256_arm64=516893301e9ec0f2594edfcf8f943ec3b3ba96f3aad2b507eff2b71e644e5fca

ensure_cosign() { # sets COSIGN to a cosign binary whose bytes match the pin
    local arch want got
    arch="$(dpkg --print-architecture)"
    want="COSIGN_SHA256_$arch"; want="${!want:-}"
    [[ -n "$want" ]] || die "No cosign checksum for $arch in install.sh."
    COSIGN="${COSIGN_DIR:-/usr/local/lib/axiam}/cosign-$COSIGN_VERSION"
    if [[ "$(sha256sum "$COSIGN" 2>/dev/null | cut -d' ' -f1)" != "$want" ]]; then
        install -d -m 0755 "$(dirname "$COSIGN")"
        curl -fsSL --proto '=https' --tlsv1.2 -o "$COSIGN.new" \
            "https://github.com/sigstore/cosign/releases/download/$COSIGN_VERSION/cosign-linux-$arch" \
            || die "Cannot download cosign $COSIGN_VERSION."
        got="$(sha256sum "$COSIGN.new" | cut -d' ' -f1)"
        [[ "$got" == "$want" ]] || { rm -f "$COSIGN.new"; die "cosign $COSIGN_VERSION has SHA-256 $got, not the pinned $want."; }
        chmod 0755 "$COSIGN.new" && mv "$COSIGN.new" "$COSIGN"
    fi
}

# Each image: look up the digest the tag points at, verify that digest against
# the release workflow run of this very tag, and deploy the digest only. The pin
# is one file per release, which axiam-tech-up adds to the compose files.
stage_images() {
    say "Images $AXIAM_IMAGE_TAG"
    [[ "$AXIAM_TAG" == "v$AXIAM_IMAGE_TAG" ]] \
        || die "install.env: AXIAM_IMAGE_TAG ($AXIAM_IMAGE_TAG) is not the release of AXIAM_TAG ($AXIAM_TAG). Nothing was deployed."
    ensure_cosign
    local name repo digest pin="$CONF_DIR/images/$AXIAM_IMAGE_TAG.yml"
    local identity="https://github.com/ilpanich/axiam/.github/workflows/release.yml@refs/tags/$AXIAM_TAG"
    install -d -o "$OPERATOR" -g "$OPERATOR" -m 0700 "$CONF_DIR" "$CONF_DIR/images"
    printf '# Written by install.sh: the verified images of %s.\nservices:\n' "$AXIAM_TAG" > "$pin.new"
    for name in server frontend; do
        repo="ghcr.io/ilpanich/axiam/$name"
        digest="$(docker buildx imagetools inspect "$repo:$AXIAM_IMAGE_TAG" --format '{{json .Manifest}}' | jq -r .digest)" \
            || die "Cannot read the digest of $repo:$AXIAM_IMAGE_TAG."
        [[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] || die "$repo:$AXIAM_IMAGE_TAG has no digest."
        "$COSIGN" verify "$repo@$digest" --certificate-identity "$identity" \
            --certificate-oidc-issuer https://token.actions.githubusercontent.com >/dev/null \
            || die "$repo@$digest is not signed by release.yml at $AXIAM_TAG. Nothing was deployed."
        docker image inspect "$repo@$digest" >/dev/null 2>&1 || docker pull -q "$repo@$digest" >/dev/null \
            || die "Cannot pull $repo@$digest."
        printf '  axiam-%s:\n    image: "%s:%s@%s"\n' "$name" "$repo" "$AXIAM_IMAGE_TAG" "$digest" >> "$pin.new"
        ok "$repo:$AXIAM_IMAGE_TAG is $digest, signature verified"
    done
    mv "$pin.new" "$pin"
    chown "$OPERATOR:" "$pin"
}

# ── stack configuration (runbook §9.2, §9.3) ────────────────────────────────
stage_config() {
    say "Stack configuration"
    # axiam-tech-up refuses to start a release without its verified digests.
    [[ -s "$CONF_DIR/images/$AXIAM_IMAGE_TAG.yml" ]] || stage_images
    at_rest_guard "$CONF_DIR" "$AXIAM_IMAGE_TAG" || die "Nothing was changed."
    settle_at_rest_format
    check_envelope_only
    install -d -o "$OPERATOR" -g "$OPERATOR" -m 0700 "$CONF_DIR"
    at_rest_mark "$CONF_DIR" "$AT_REST_FORMAT"   # before the setting that writes new values
    [[ ! -f "$CONF_DIR/at-rest-new" ]] || chown "$OPERATOR:" "$CONF_DIR/at-rest-new"
    render "$HERE/compose.override.yml.tmpl" "$CONF_DIR/compose.override.yml"
    install -m 0644 "$HERE/window.override.yml" "$CONF_DIR/window.override.yml"
    # Read by Vault (another uid) once upgrade-stack has replaced it.
    install -d -o "$OPERATOR" -g "$OPERATOR" -m 0755 "$CONF_DIR/vault"
    install -o "$OPERATOR" -g "$OPERATOR" -m 0644 "$HERE/vault.hcl" "$CONF_DIR/vault/vault.hcl"
    chown "$OPERATOR:" "$CONF_DIR"/*.yml
    local tenant=""
    [[ -f "$CONF_DIR/settings.env" ]] && tenant="$(sed -n 's/^AXIAM_CERT_TENANT_ID=//p' "$CONF_DIR/settings.env")"
    {
        echo "# Written by install.sh; re-running it rewrites this file (the tenant is kept)."
        printf '%s=%q\n' AXIAM_DIR "$AXIAM_DIR" AXIAM_IMAGE_TAG "$AXIAM_IMAGE_TAG" \
            ISSUER_HOST "$ISSUER_HOST" WEBAUTHN_RP_ID "$WEBAUTHN_RP_ID" \
            BOOTSTRAP_ADMIN_EMAIL "$BOOTSTRAP_ADMIN_EMAIL"
        [[ -z "$tenant" ]] || printf 'AXIAM_CERT_TENANT_ID=%s\n' "$tenant"
    } > "$CONF_DIR/settings.env"
    chown "$OPERATOR:" "$CONF_DIR/settings.env"; chmod 0600 "$CONF_DIR/settings.env"
    install -m 0755 "$HERE/axiam-tech-up" /usr/local/bin/axiam-tech-up
    install -m 0755 "$HERE/axiam-tech-data" /usr/local/bin/axiam-tech-data
    install -m 0644 "$HERE/at-rest.sh" /usr/local/bin/at-rest.sh   # sourced by axiam-tech-data

    # client-ca.pem must exist and parse while client certificates are accepted.
    # Until the conformance CA arrives (runbook §11.2), it names a CA whose key
    # was destroyed the moment it was made: nothing can chain to it.
    local ca="$AXIAM_DIR/docker/.secrets/server-tls/client-ca.pem"
    if [[ ! -s "$ca" ]]; then
        local tmp; tmp="$(mktemp -d)"
        openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -days 3650 \
            -subj "/CN=axiam.tech placeholder client CA (key destroyed)" \
            -keyout "$tmp/k" -out "$tmp/c" 2>/dev/null
        install -o 65532 -g 65532 -m 0644 "$tmp/c" "$ca"
        rm -rf "$tmp"
    fi
    ok "Override, settings, axiam-tech-up and the placeholder client CA are in place"
}

# ── the stack and Vault (runbook §9.4) ──────────────────────────────────────
stage_stack() {
    say "AXIAM stack and Vault (Shamir 5/3)"
    # A fresh login shell, so the docker group added above applies.
    [[ -t 0 ]] || die "The first run shows the Vault shares and needs a terminal: run.sh install uses ssh -t."
    # A login shell, so the docker group added by the docker stage applies.
    sudo -u "$OPERATOR" -i axiam-tech-up
}

# ── systemd: start on boot, renew the Vault token daily (runbook §9.5) ──────
stage_units() {
    say "systemd units"
    cat > /etc/systemd/system/axiam-stack.service <<UNIT
[Unit]
Description=AXIAM stack (axiam.tech). Vault starts SEALED: ssh in and run axiam-tech-up.
After=docker.service network-online.target
Wants=network-online.target
Requires=docker.service

[Service]
Type=oneshot
RemainAfterExit=yes
User=$OPERATOR
ExecStart=/usr/local/bin/axiam-tech-up

[Install]
WantedBy=multi-user.target
UNIT
    cat > /etc/systemd/system/axiam-vault-token-renew.service <<UNIT
[Unit]
Description=Renew axiam-server's periodic Vault token (768h period)

[Service]
Type=oneshot
User=$OPERATOR
ExecStart=/usr/local/bin/axiam-tech-up --renew-token
UNIT
    cat > /etc/systemd/system/axiam-vault-token-renew.timer <<'UNIT'
[Unit]
Description=Renew axiam-server's Vault token daily

[Timer]
OnCalendar=daily
RandomizedDelaySec=1h
Persistent=true

[Install]
WantedBy=timers.target
UNIT
    systemctl daemon-reload
    systemctl enable axiam-stack.service >/dev/null 2>&1
    systemctl enable --now axiam-vault-token-renew.timer >/dev/null 2>&1
    ok "axiam-stack.service enabled; token renewal timer active"
}

# ── verify (runbook §10, the parts that can run on the VM) ──────────────────
stage_verify() {
    say "Verification"
    local fail=0 disco u="https://$ISSUER_HOST"
    disco="$(mktemp)"; trap 'rm -f "$disco"' RETURN
    pass() { ok "$1"; }
    flop() { printf '✗ %s\n' "$1"; fail=1; }
    curl -fsS "$u/.well-known/openid-configuration" > "$disco" 2>/dev/null || true
    if jq -e --arg i "$u" '.issuer == $i' "$disco" >/dev/null 2>&1; then pass "issuer is $u"; else flop "issuer is $u"; fi
    if jq -e --arg m "$u:$MTLS_PORT/" '.mtls_endpoint_aliases.token_endpoint | startswith($m)' "$disco" >/dev/null 2>&1
        then pass "mtls_endpoint_aliases point at :$MTLS_PORT"; else flop "mtls_endpoint_aliases point at :$MTLS_PORT"; fi
    if curl -fsS "$u:$MTLS_PORT/.well-known/openid-configuration" 2>/dev/null | jq -e --arg i "$u" '.issuer == $i' >/dev/null 2>&1
        then pass ":$MTLS_PORT answers with the same issuer"; else flop ":$MTLS_PORT answers with the same issuer"; fi
    if curl -fsS -o /dev/null "$u/login" 2>/dev/null; then pass "the console serves /login"; else flop "the console serves /login"; fi
    # The edge's headers (runbook §8.4): HSTS on the backend's paths too, and no
    # product banner from either upstream.
    local hdr
    for path in /.well-known/openid-configuration /login; do
        hdr="$(curl -sS -o /dev/null -D - "$u$path" 2>/dev/null | tr -d '\r')"
        if grep -qi '^strict-transport-security: max-age=31536000; includeSubDomains$' <<<"$hdr"
            then pass "$path carries HSTS"; else flop "$path carries HSTS"; fi
        if grep -qiE '^(server|via):' <<<"$hdr"
            then flop "$path must not send Server or Via"; else pass "$path sends no Server or Via"; fi
    done
    if curl -fsS "$u/health/jobs" 2>/dev/null | jq -e . >/dev/null 2>&1
        then flop "/health/jobs must not reach the backend"; else pass "/health/jobs is not routed to the backend"; fi
    for p in 443 "$MTLS_PORT"; do
        if openssl s_client -connect "$ISSUER_HOST:$p" -servername "$ISSUER_HOST" -tls1_2 </dev/null >/dev/null 2>&1
            then flop ":$p must refuse TLS 1.2"; else pass ":$p refuses TLS 1.2"; fi
    done
    # Post-quantum key exchange: ask the running Caddy, not the file. Ubuntu 24.04's
    # openssl cannot offer the group itself (runbook §10 has a check from outside).
    if curl -fsS http://localhost:2019/config/ 2>/dev/null \
        | jq -e '[.apps.http.servers[]?.tls_connection_policies[]? | select(.match)]
            | length > 0 and all(.curves[0] == "x25519mlkem768")' >/dev/null 2>&1
        then pass ":443 prefers X25519MLKEM768"; else flop ":443 prefers X25519MLKEM768"; fi
    # After an upgrade: the containers run the release install.env names.
    local c img want
    for c in axiam-server axiam-frontend; do
        img="$(docker inspect --format '{{.Config.Image}}' "$c" 2>/dev/null || true)"
        if [[ "$img" == *":$AXIAM_IMAGE_TAG@sha256:"* ]]; then pass "$c runs $AXIAM_IMAGE_TAG"; else flop "$c runs ${img:-nothing}, not $AXIAM_IMAGE_TAG"; fi
    done
    # And the components upgrade-stack chose (UPGRADE-STACK.md), if any.
    if [[ -f "$CONF_DIR/stack.env" ]]; then
        while IFS='=' read -r c want; do
            want="${want//\"/}"; c="axiam-$(tr '[:upper:]' '[:lower:]' <<<"${c%_IMAGE}")"
            img="$(docker inspect --format '{{.Config.Image}}' "$c" 2>/dev/null || true)"
            if [[ "$img" == "$want" ]]; then pass "$c runs the image of stack.env (${want:0:60}…)"; else flop "$c runs ${img:-nothing}, not $want"; fi
        done < <(grep '_IMAGE=' "$CONF_DIR/stack.env")
    fi
    # The database is at the last migration of the release's own code. A higher
    # number is possible after going back without restoring (UPGRADE.md).
    local have
    have="$(sudo -u "$OPERATOR" -H axiam-tech-data schema 2>/dev/null || true)"
    want="$(grep -oE '^const SCHEMA_V[0-9]+' "$AXIAM_DIR/crates/axiam-db/src/schema.rs" | grep -oE '[0-9]+$' | sort -n | tail -1)"
    if [[ "$have" =~ ^[0-9]+$ ]] && (( have >= want ))
        then pass "the database is at migration v$have (this release brings v$want)"
        else flop "the database is at migration v${have:-?}; this release brings v$want: docker logs axiam-server"; fi
    if [[ "$(curl -s -o /dev/null -w '%{http_code}' "http://$ISSUER_HOST/")" == 308 ]]
        then pass "http:// redirects to https://"; else flop "http:// redirects to https://"; fi
    if RENEWED_LINEAGE="/etc/letsencrypt/live/$ISSUER_HOST" /etc/letsencrypt/renewal-hooks/deploy/axiam.sh
        then pass "the renewal hook reinstalls the leaf and signals the server (no issuance)"
        else flop "the renewal hook"; fi
    { date -u; free -m; docker stats --no-stream --format 'table {{.Name}}\t{{.MemUsage}}\t{{.CPUPerc}}'; } \
        | tee -a "$CONF_DIR/footprint.log"
    chown "$OPERATOR:" "$CONF_DIR/footprint.log"
    # For you to read, not a failure: what the server itself warned about.
    printf '\n  Warnings and errors in the log since axiam-server started (what they mean: UPGRADE.md, step 5):\n'
    docker inspect --format '  (started {{.State.StartedAt}}, {{.RestartCount}} automatic restarts)' axiam-server
    # --since: a container that was stopped and started again keeps its earlier log.
    docker logs --since "$(docker inspect --format '{{.State.StartedAt}}' axiam-server)" axiam-server 2>&1 | jq -rR 'fromjson? | select(.level == "WARN" or .level == "ERROR" or (.fields.message // "" | startswith("No deployment operator"))) | .level + "  " + .fields.message' \
        | cut -c1-230 | sort | uniq -c | sort -rn | head -20
    (( fail == 0 )) || die "Some checks failed (above). Fix, then: sudo $0 --only verify"
    cat <<NEXT

  Installed. Still for you, in this order (runbook §9.6, §10, §11):
    1. On a first install only: https://$ISSUER_HOST/bootstrap with $BOOTSTRAP_ADMIN_EMAIL; then enrol a
       passkey or TOTP for that admin BEFORE anything else.
    2. From your PC: ./run.sh check-ports (only 22, 80, 443 and $MTLS_PORT answer).
    3. After any reboot: ssh in and run axiam-tech-up (3 of the 5 shares).
NEXT
}

FROM=""; ONLY=""; UNTIL=""
while (( $# )); do
    case "$1" in
        --from)  FROM="${2:?--from needs a stage}"; shift 2 ;;
        --only)  ONLY="${2:?--only needs a stage}"; shift 2 ;;
        --until) UNTIL="${2:?--until needs a stage}"; shift 2 ;;
        -h|--help) sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) die "unknown argument: $1" ;;
    esac
done
for s in ${FROM:+$FROM} ${ONLY:+$ONLY} ${UNTIL:+$UNTIL}; do
    [[ " ${STAGES[*]} " == *" $s "* ]] || die "unknown stage: $s (${STAGES[*]})"
done

started=""; [[ -z "$FROM" ]] && started=1
for s in "${STAGES[@]}"; do
    [[ -n "$ONLY" && "$s" != "$ONLY" ]] && continue
    [[ -z "$started" && "$s" == "$FROM" ]] && started=1
    [[ -n "$ONLY" || -n "$started" ]] || continue
    # preflight always runs before anything else: it is cheap and it refuses early.
    [[ "$s" != preflight && -z "${PREFLIGHT_DONE:-}" ]] && { stage_preflight; PREFLIGHT_DONE=1; }
    "stage_$s"
    if [[ "$s" == preflight ]]; then PREFLIGHT_DONE=1; fi
    if [[ "$s" == "$UNTIL" ]]; then break; fi
done
