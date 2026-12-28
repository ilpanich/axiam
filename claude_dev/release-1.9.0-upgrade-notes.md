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

## Permission checks about an account that may not act are denied (#1113)

**What changes.** A check whose subject is a user who is `Locked`, `Inactive`, `Deleted` or
`Anonymized`, or a service account that is not `Active`, answers `allowed: false` with `reason_code`
`no_grant`, over REST, gRPC, AMQP and UMA. Until 1.8 it was answered from the roles still assigned. The
temporary lockout after wrong passwords and an unverified address change nothing.

**Who is affected.** A service that asks about subjects other than its caller, for example for a
background job of a user who has since been disabled, or for a service account that was never active.

**What to do.** Look for such jobs before the upgrade. Run them as a service account of their own, or
make the account active again. Nothing has to be migrated: roles stay assigned.
