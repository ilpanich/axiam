locals {
  hosts = var.publish_apex ? toset(["id", "@", "www"]) : toset(["id"])

  # Cloudflare takes the zone apex as the zone's own name.
  fqdn = { for h in local.hosts : h => (h == "@" ? var.zone_name : "${h}.${var.zone_name}") }

  caa_issuer = { letsencrypt = "letsencrypt.org", sectigo = "sectigo.com" }
}

# A records only, and never proxied.
#
# proxied = false is load-bearing, not a preference. Behind Cloudflare's proxy
# (the orange cloud) Cloudflare would terminate TLS: AXIAM could no longer
# verify client certificates on 8443 (FAPI's tls_client_auth fails), every
# client would share Cloudflare's addresses for rate limiting, and the
# certificate on the wire would be Cloudflare's, not the one runbook §7 issues.
#
# No AAAA for id.axiam.tech (runbook §1.4): 8443 is published on IPv4 only.
resource "cloudflare_dns_record" "a" {
  for_each = local.fqdn

  zone_id = var.zone_id
  name    = each.value
  type    = "A"
  content = var.ipv4
  ttl     = var.ttl
  proxied = false
  comment = "axiam.tech VM (infra/axiam-tech-vm). DNS only: never proxy (runbook §6)."
}

resource "cloudflare_dns_record" "caa_issue" {
  count = var.ca == null ? 0 : 1

  zone_id = var.zone_id
  name    = var.zone_name
  type    = "CAA"
  ttl     = var.ttl
  comment = "Only the CA chosen in runbook §7 may issue for axiam.tech."
  data = {
    flags = 0
    tag   = "issue"
    value = local.caa_issuer[var.ca]
  }
}

# No CA may issue a wildcard for the zone. Without an issuewild record the
# issue record above also governs wildcards (RFC 8659 §4.3), and nothing here
# uses one: every name is listed in the leaf.
resource "cloudflare_dns_record" "caa_issuewild" {
  count = var.ca == null ? 0 : 1

  zone_id = var.zone_id
  name    = var.zone_name
  type    = "CAA"
  ttl     = var.ttl
  comment = "No wildcard certificates for axiam.tech, from any CA."
  data = {
    flags = 0
    tag   = "issuewild"
    value = ";"
  }
}

resource "cloudflare_dns_record" "caa_iodef" {
  count = var.ca != null && var.caa_iodef != null ? 1 : 0

  zone_id = var.zone_id
  name    = var.zone_name
  type    = "CAA"
  ttl     = var.ttl
  data = {
    flags = 0
    tag   = "iodef"
    value = var.caa_iodef
  }
}
