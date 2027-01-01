# State encryption — OpenTofu only, and ignored by Terraform BY DESIGN.
#
# Terraform does not read `.tofu` files at all, so this tree validates under
# both binaries while using the one OpenTofu-only feature that matters here.
# Nothing else in `tofu/` uses OpenTofu-only syntax.
#
# ###########################################################################
# WHY THE STATE IS A SECRET
# ###########################################################################
#
# Stage 20's state holds the SurrealDB root password and the RabbitMQ password
# (inside the AMQP URL). Stage 30's holds the server's Vault token — which is a
# bearer credential for a Vault containing the OPAQUE setup key, the auth pepper
# and the JWT signing key. OpenTofu writes all of that in cleartext unless a
# stage links one of the two files here.
#
# The passphrase is held like an unseal share: OFF THE PI. If it is in a file
# next to the state, you have encrypted the state against someone who steals the
# backup and nobody else — which is a real threat model, but say out loud that
# it is the one you chose. A state whose passphrase is lost is a state you no
# longer have, and stage 20 will not re-mint credentials that a live datastore
# has already recorded.
#
# ###########################################################################
# TO TURN IT ON
# ###########################################################################
#
# OpenTofu reads configuration per root module, so each stage gets a link NAMED
# `encryption.tofu`. From infra/rpi5-k3s:
#
# 1. Set the passphrase (16 characters or more) for every run. run.sh refuses to
#    run a linked stage without it:
#
#      read -rs TF_VAR_state_passphrase && export TF_VAR_state_passphrase
#
# 2. A stage that already has a plaintext state: BACK THE STATE UP, link the
#    migration file, and apply once (`./run.sh apply <stage>`):
#
#      ln -sfn ../encryption-migrate.tofu tofu/<stage>/encryption.tofu
#
# 3. Then, and at once for a new stage, link this file and keep it:
#
#      ln -sfn ../encryption.tofu tofu/<stage>/encryption.tofu
#
# 4. Delete the plaintext copies the migration leaves behind
#    (`*.tfstate.backup` beside the state, and your step 2 backup).

# From TF_VAR_state_passphrase. Ephemeral, so that it is written to no plan and
# no state. Never put it in a .tfvars file: a file holding the key to the state
# defeats encrypting the state.
variable "state_passphrase" {
  type      = string
  sensitive = true
  ephemeral = true
}

terraform {
  encryption {
    key_provider "pbkdf2" "passphrase" {
      passphrase = var.state_passphrase
    }

    method "aes_gcm" "default" {
      keys = key_provider.pbkdf2.passphrase
    }

    state {
      method = method.aes_gcm.default
      # Refuses to read or write an unencrypted state.
      enforced = true
    }

    # The plan file too: a saved plan contains the same values as the state it
    # would produce, and run.sh writes one for every apply.
    plan {
      method   = method.aes_gcm.default
      enforced = true
    }
  }
}
