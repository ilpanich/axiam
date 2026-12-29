# Vault's configuration once `./run.sh upgrade-stack` has replaced Vault; until
# then the VM uses the release's own docker/vault/vault.hcl. Everything up to
# cluster_addr is the same as there, where the comments explain each setting.
ui = false

storage "raft" {
  path    = "/vault/data"
  node_id = "axiam-vault-0"
}

listener "tcp" {
  address         = "0.0.0.0:8200"
  tls_cert_file   = "/vault/tls/server.pem"
  tls_key_file    = "/vault/tls/server-key.pem"
  tls_min_version = "tls13"
}

api_addr     = "https://vault:8200"
cluster_addr = "https://vault:8201"

# HashiCorp recommends this for Raft storage, and from 2.0 the image cannot lock
# memory: Vault would exit at start. This VM has a swap file, so axiam-tech-up
# gives the container equal memory limits instead, which leaves it no swap.
disable_mlock = true

# `./run.sh backup` makes a temporary root token from three shares, because this
# VM keeps none. From 2.0 Vault asks for a token to begin with, which nobody has.
# This restores the old behaviour: starting an attempt is open to whoever reaches
# the listener (loopback and the stack's own network); completing one still takes
# the shares. Vault 1.x ignores the line with a warning.
enable_unauthenticated_access = ["generate-root"]
