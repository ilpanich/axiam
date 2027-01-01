# ONE apply, for a stage whose state is still plaintext: it may be read, and is
# written back encrypted. See encryption.tofu, and link that file afterwards —
# this one would keep accepting a plaintext state.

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

    method "unencrypted" "migrate" {}

    state {
      method = method.aes_gcm.default
      fallback {
        method = method.unencrypted.migrate
      }
    }

    plan {
      method = method.aes_gcm.default
      fallback {
        method = method.unencrypted.migrate
      }
    }
  }
}
