# Offline tests: `tofu test`. The Cloudflare provider is mocked; no token needed.

mock_provider "cloudflare" {}

variables {
  zone_id = "0123456789abcdef0123456789abcdef"
  ipv4    = "198.51.100.10"
}

run "three_a_records_never_proxied" {
  command = plan

  assert {
    condition     = toset([for r in cloudflare_dns_record.a : r.name]) == toset(["id.axiam.tech", "axiam.tech", "www.axiam.tech"])
    error_message = "id, the apex and www."
  }
  assert {
    condition     = alltrue([for r in cloudflare_dns_record.a : r.type == "A" && r.content == "198.51.100.10" && r.proxied == false])
    error_message = "A records to the VM, DNS only: proxying would terminate TLS at Cloudflare and break mTLS (runbook §6)."
  }
  assert {
    condition     = length(cloudflare_dns_record.caa_issue) == 0 && length(cloudflare_dns_record.caa_issuewild) == 0 && length(cloudflare_dns_record.caa_iodef) == 0
    error_message = "No CAA record until the CA is chosen."
  }
}

run "id_only" {
  command = plan

  variables {
    publish_apex = false
  }

  assert {
    condition     = keys(cloudflare_dns_record.a) == ["id"]
    error_message = "Only id.axiam.tech."
  }
}

run "caa_follows_the_chosen_ca" {
  command = plan

  variables {
    ca        = "sectigo"
    caa_iodef = "mailto:security@axiam.tech"
  }

  assert {
    condition     = cloudflare_dns_record.caa_issue[0].data.value == "sectigo.com" && cloudflare_dns_record.caa_issue[0].data.tag == "issue"
    error_message = "CAA issue names the chosen CA."
  }
  assert {
    condition     = cloudflare_dns_record.caa_issuewild[0].data.tag == "issuewild" && cloudflare_dns_record.caa_issuewild[0].data.value == ";"
    error_message = "CAA issuewild forbids wildcards from every CA."
  }
  assert {
    condition     = cloudflare_dns_record.caa_iodef[0].data.value == "mailto:security@axiam.tech"
    error_message = "CAA iodef is published when asked."
  }
}

run "an_unknown_ca_is_refused" {
  command = plan

  variables {
    ca = "digicert"
  }

  expect_failures = [var.ca]
}

run "an_ipv6_address_is_refused" {
  command = plan

  variables {
    ipv4 = "2001:db8::10"
  }

  expect_failures = [var.ipv4]
}
