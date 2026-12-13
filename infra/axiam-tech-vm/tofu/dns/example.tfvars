# Copy to axiam-tech.auto.tfvars in this directory (gitignored):
#
#     cp example.tfvars axiam-tech.auto.tfvars
#
# NO SECRETS HERE. The Cloudflare API token comes from CLOUDFLARE_API_TOKEN in
# the environment of the command (runbook §6.1). The VM's address is passed by
# run.sh from ../vm; do not set ipv4 here.

# REQUIRED. Dashboard → axiam.tech → Overview → "Zone ID" (right column).
zone_id = "0123456789abcdef0123456789abcdef"

# The CA of runbook §7: "letsencrypt" or "sectigo". Leave null until chosen.
# ca        = "letsencrypt"
# caa_iodef = "mailto:<maintainer contact>"

# Optional; the defaults are shown.
# publish_apex = true
# ttl          = 300
