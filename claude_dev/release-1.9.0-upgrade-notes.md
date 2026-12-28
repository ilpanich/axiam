# AXIAM 1.9.0 upgrade notes

What changes, who is affected, what to do.

## Kubernetes: the Vault StatefulSet starts `vault` directly (#1133)

**What changes.** `k8s/vault/statefulset.yml` sets `command:` in place of `args:`, so the image's
entrypoint no longer runs, and `SKIP_CHOWN` is gone. Data, volumes and configuration are unchanged.

**Who is affected.** Deployments that apply `k8s/vault/` (including the Raspberry Pi overlay).
Docker Compose and the VM recipe are not affected. A pod built from the old manifest with the image
it names did not start; a deployment that works today was changed by hand, and applying the new
manifest overwrites that change.

**What to do.**

1. Have the unseal shares at hand (not needed with auto-unseal). Applying the change replaces the
   pod, and a new Vault process starts sealed.
2. `kubectl apply -k k8s/` (or your overlay).
3. If `vault-0` was crash-looping or sealed (not Ready), delete it:
   `kubectl -n axiam delete pod vault-0`. A StatefulSet does not replace a pod that is not Ready.
4. Unseal (a Vault that never ran needs `vault operator init` first).
