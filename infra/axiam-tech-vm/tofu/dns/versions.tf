# The axiam.tech DNS records on Cloudflare. Stage 2 of 2: it takes the VM's
# addresses from ../vm (run.sh passes them) and publishes exactly the records
# claude_dev/axiam-tech-vm-runbook.md §6 lists. Every other record in the zone
# is left alone: this stage owns only what it creates.
terraform {
  required_version = ">= 1.6"

  # Local state, outside the repository (~/axiam-infra/state/axiam-tech/dns/).
  backend "local" {}

  required_providers {
    cloudflare = {
      # EXACT pin. 5.30.0 was the newest release on 2026-12-13. Bump
      # deliberately: the 4.x -> 5.x rewrite renamed resources, and later
      # majors may again.
      source  = "cloudflare/cloudflare"
      version = "5.30.0"
    }
  }
}

# No arguments: the provider reads CLOUDFLARE_API_TOKEN from the environment.
# The token is scoped to Zone.DNS:Edit on axiam.tech only (runbook §6.1); in HCL
# or a tfvars file it would end up in the state.
provider "cloudflare" {}
