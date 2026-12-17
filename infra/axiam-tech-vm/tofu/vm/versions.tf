# The axiam.tech VM on Infomaniak Public Cloud (OpenStack): the public target of
# the OpenID certification runs and the showcase.
# claude_dev/axiam-tech-vm-runbook.md §4 says why it is shaped this way.
#
# Stage 1 of 2. Stage 2, ../dns, publishes the records on Cloudflare from this
# stage's outputs. They are separate root modules so that neither cloud's
# credentials are needed to plan the other.
terraform {
  # Same floor as infra/bench-vm/ and infra/rpi5-k3s/.
  required_version = ">= 1.6"

  # Local state, at the path run.sh passes with -backend-config, OUTSIDE the
  # repository (~/axiam-infra/state/axiam-tech/vm/): a `git clean` must not be
  # able to lose track of a billed VM.
  backend "local" {}

  required_providers {
    openstack = {
      # EXACT pin, the same as infra/bench-vm/. Bump both together.
      source  = "terraform-provider-openstack/openstack"
      version = "3.4.0"
    }
  }
}

# No arguments: the provider reads OS_* from the sourced openrc. A credential
# in HCL or a tfvars file would end up in the state.
provider "openstack" {}
