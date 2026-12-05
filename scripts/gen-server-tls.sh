#!/usr/bin/env bash
# Generate a private CA and a TLS 1.3 server certificate for axiam-server's own
# listeners (REST :8090 and gRPC :50051), used by `just prod-up-security`.
#
# The high-security profile terminates TLS in the server process too, so no
# credential, token or session cookie crosses the Docker network in clear
# between the edge proxy / frontend and the backend. The certificate is issued
# for the compose service name (what the frontend and an edge on the same
# network dial) plus localhost, because the listeners are published on the
# loopback for an edge proxy on the host.
#
# Bring your own instead: put `fullchain.pem`, `privkey.pem` and `ca.pem` into
# docker/.secrets/server-tls/ (an ACME leaf, an internal CA, or a certificate
# issued by AXIAM's own organization CA) and this script leaves them alone.
#
# Layout:
#   docker/.secrets/server-tls/       fullchain.pem + privkey.pem, mounted
#                                     read-only into axiam-server only
#   docker/.secrets/server-tls-trust/ ca.pem, the public trust anchor, mounted
#                                     into axiam-frontend (its nginx verifies
#                                     the backend against it) and handed to an
#                                     edge proxy on the host
#   docker/.secrets/server-tls-ca/    the CA private key; mounted nowhere
#
# Ed25519 for both the CA and the leaf (CLAUDE.md "Security Standards"). Every
# client on this hop — rustls in the server, OpenSSL in nginx, Go in Caddy —
# verifies Ed25519. Idempotent: existing material is never rotated silently.
set -euo pipefail

OUT_DIR="${SERVER_TLS_DIR:-docker/.secrets/server-tls}"
CA_DIR="${SERVER_TLS_CA_DIR:-docker/.secrets/server-tls-ca}"
TRUST_DIR="${SERVER_TLS_TRUST_DIR:-docker/.secrets/server-tls-trust}"
SERVER_HOST="${SERVER_HOST:-axiam-server}"
DAYS="${SERVER_CERT_DAYS:-397}"

mkdir -p "$OUT_DIR" "$CA_DIR" "$TRUST_DIR"

if [[ -f "$OUT_DIR/fullchain.pem" && -f "$OUT_DIR/privkey.pem" ]]; then
  echo "→ Server TLS material already present in $OUT_DIR — leaving it alone."
  echo "  (Delete $OUT_DIR and $CA_DIR and re-run to rotate.)"
  exit 0
fi

echo "→ Generating a private CA and server certificate in $OUT_DIR"
echo "  server hostname (SAN): $SERVER_HOST, localhost, 127.0.0.1"

if [[ ! -f "$CA_DIR/ca.key" || ! -f "$CA_DIR/ca.pem" ]]; then
  openssl genpkey -algorithm ed25519 -out "$CA_DIR/ca.key" 2>/dev/null
  openssl req -x509 -new -key "$CA_DIR/ca.key" -days 1825 \
    -subj "/CN=AXIAM Server CA/O=AXIAM" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -out "$CA_DIR/ca.pem" 2>/dev/null
  chmod 600 "$CA_DIR/ca.key"
fi

openssl genpkey -algorithm ed25519 -out "$OUT_DIR/privkey.pem" 2>/dev/null
openssl req -new -key "$OUT_DIR/privkey.pem" -subj "/CN=${SERVER_HOST}/O=AXIAM" \
  -out "$OUT_DIR/server.csr" 2>/dev/null
cat > "$OUT_DIR/server.ext" <<EXT
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:${SERVER_HOST}, DNS:localhost, IP:127.0.0.1
EXT
openssl x509 -req -in "$OUT_DIR/server.csr" -CA "$CA_DIR/ca.pem" -CAkey "$CA_DIR/ca.key" \
  -CAcreateserial -out "$OUT_DIR/server.pem" -days "$DAYS" \
  -extfile "$OUT_DIR/server.ext" 2>/dev/null
cat "$OUT_DIR/server.pem" "$CA_DIR/ca.pem" > "$OUT_DIR/fullchain.pem"
cp "$CA_DIR/ca.pem" "$TRUST_DIR/ca.pem"
rm -f "$OUT_DIR/server.csr" "$OUT_DIR/server.ext" "$OUT_DIR/server.pem" "$CA_DIR/ca.srl"

# The server runs distroless as a non-root user and must read its key; the
# directory is mounted into that container only. The CA key stays in a
# directory no container mounts.
chmod 644 "$OUT_DIR/fullchain.pem" "$TRUST_DIR/ca.pem" "$OUT_DIR/privkey.pem"

echo "→ Done. Leaf valid ${DAYS} days; the server re-reads it on SIGHUP and hourly."
