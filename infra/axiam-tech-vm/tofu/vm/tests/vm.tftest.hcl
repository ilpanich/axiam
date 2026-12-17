# Offline tests: `tofu test` (or `terraform test`, 1.7+). No cloud and no
# credentials; the provider is mocked, so these check this module's own logic.
# The sizing gate is tested on its own in sizing.tftest.hcl: the flavor's ram
# and disk cannot be mocked, so here the gate is overridden.

mock_provider "openstack" {
  mock_data "openstack_compute_flavor_v2" {
    defaults = { id = "flavor-id" }
  }
  mock_data "openstack_images_image_v2" {
    defaults = { id = "image-id" }
  }
  mock_data "openstack_networking_network_v2" {
    defaults = { id = "network-id" }
  }
  mock_resource "openstack_networking_port_v2" {
    defaults = { id = "port-id", all_fixed_ips = ["198.51.100.10", "2001:db8::10"] }
  }
}

override_module {
  target = module.sizing
}

variables {
  ssh_allowed_cidrs   = ["203.0.113.7/32"]
  ssh_public_key_path = "tests/fixture.pub"
}

run "public_ports_are_exactly_80_443_and_ipv4_8443" {
  command = plan

  assert {
    condition     = length(openstack_networking_secgroup_rule_v2.public) == 5
    error_message = "Five public rules: 80 and 443 on both families, 8443 on IPv4."
  }
  assert {
    condition     = toset([for r in openstack_networking_secgroup_rule_v2.public : r.port_range_min]) == toset([80, 443, 8443])
    error_message = "Only 80, 443 and 8443 are public."
  }
  assert {
    condition     = alltrue([for r in openstack_networking_secgroup_rule_v2.public : r.direction == "ingress" && r.protocol == "tcp" && r.port_range_min == r.port_range_max])
    error_message = "Every public rule is one inbound TCP port."
  }
  assert {
    condition     = alltrue([for r in openstack_networking_secgroup_rule_v2.public : r.ethertype == "IPv4" if r.port_range_min == 8443])
    error_message = "8443 must never be open over IPv6 (runbook §1.4)."
  }
}

run "ssh_only_from_the_operator" {
  command = plan

  variables {
    ssh_allowed_cidrs = ["203.0.113.7/32", "2001:db8::/64"]
  }

  assert {
    condition     = length(openstack_networking_secgroup_rule_v2.ssh) == 2
    error_message = "One SSH rule per allowed CIDR."
  }
  assert {
    condition     = openstack_networking_secgroup_rule_v2.ssh["2001:db8::/64"].ethertype == "IPv6" && openstack_networking_secgroup_rule_v2.ssh["203.0.113.7/32"].ethertype == "IPv4"
    error_message = "Each CIDR gets the rule of its address family."
  }
}

run "ssh_from_anywhere_is_refused" {
  command = plan

  variables {
    ssh_allowed_cidrs = ["0.0.0.0/0"]
  }

  expect_failures = [var.ssh_allowed_cidrs]
}

# plan, not apply: an applied port could not be torn down (prevent_destroy).
# OpenTofu fills computed attributes from the mock defaults at plan time.
run "persistent_port_carries_the_address_and_the_security_group" {
  command = plan

  assert {
    condition     = one(openstack_compute_instance_v2.this.network).port == "port-id"
    error_message = "The instance attaches through the persistent port."
  }
  assert {
    condition     = length(coalesce(openstack_compute_instance_v2.this.security_groups, [])) == 0
    error_message = "With a port, the security group is the port's, not the instance's."
  }
  assert {
    condition     = output.ipv4 == "198.51.100.10" && output.ipv6 == "2001:db8::10"
    error_message = "The outputs split the port's addresses by family."
  }
}

run "without_a_port_the_instance_joins_the_network" {
  command = plan

  variables {
    persistent_port = false
  }

  assert {
    condition     = length(openstack_networking_port_v2.public) == 0
    error_message = "No port is created."
  }
  assert {
    condition     = one(openstack_compute_instance_v2.this.network).uuid == "network-id"
    error_message = "The instance attaches to the public network directly."
  }
  assert {
    condition     = contains(openstack_compute_instance_v2.this.security_groups, "axiam-tech-edge")
    error_message = "The instance carries the security group itself."
  }
}
