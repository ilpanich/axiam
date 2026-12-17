# Copy to axiam-tech.auto.tfvars in this directory (gitignored):
#
#     cp example.tfvars axiam-tech.auto.tfvars
#
# NO SECRETS HERE. The OpenStack credentials come from your openrc, in the
# environment of the command. Nothing in this file is sensitive.

# REQUIRED. Your own address: curl -fsS https://ifconfig.me
ssh_allowed_cidrs = ["203.0.113.7/32"]

# Optional; the defaults are shown. Check the flavor's exact spelling with
# `openstack flavor list` (runbook §2.2).
# flavor_name         = "a2_ram4_disk20_perf1"
# name                = "axiam-tech"
# network_name        = "ext-net1"
# ssh_public_key_path = "~/.ssh/id_ed25519.pub"
# persistent_port     = true
