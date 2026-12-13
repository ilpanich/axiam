# One instance, one key pair, one security group, and (by default) one
# persistent public port. Runbook §1 for the topology, §2 for the sizing.

data "openstack_compute_flavor_v2" "this" {
  name = var.flavor_name
}

data "openstack_images_image_v2" "ubuntu" {
  name_regex  = var.image_name_regex
  most_recent = true
}

data "openstack_networking_network_v2" "public" {
  name = var.network_name
}

module "sizing" {
  source = "./modules/sizing"

  flavor_name = var.flavor_name
  ram_mib     = data.openstack_compute_flavor_v2.this.ram
  disk_gb     = data.openstack_compute_flavor_v2.this.disk
  min_ram_mib = var.min_ram_mib
  min_disk_gb = var.min_disk_gb
}

resource "openstack_compute_keypair_v2" "this" {
  name       = var.name
  public_key = trimspace(file(pathexpand(var.ssh_public_key_path)))
}

resource "openstack_networking_secgroup_v2" "this" {
  name        = "${var.name}-edge"
  description = "SSH from the operator; 80/443 from everyone; 8443 (AXIAM mTLS) from everyone over IPv4 only."
}

locals {
  # 8443 is IPv4 only, on purpose (runbook §1.4): over IPv6 Docker's userland
  # proxy would hand the server the gateway address, which is a trusted proxy,
  # and the client could choose its own rate-limit bucket.
  public_rules = {
    http_v4  = { port = 80, ethertype = "IPv4", cidr = "0.0.0.0/0" }
    http_v6  = { port = 80, ethertype = "IPv6", cidr = "::/0" }
    https_v4 = { port = 443, ethertype = "IPv4", cidr = "0.0.0.0/0" }
    https_v6 = { port = 443, ethertype = "IPv6", cidr = "::/0" }
    mtls_v4  = { port = 8443, ethertype = "IPv4", cidr = "0.0.0.0/0" }
  }
}

resource "openstack_networking_secgroup_rule_v2" "public" {
  for_each = local.public_rules

  security_group_id = openstack_networking_secgroup_v2.this.id
  direction         = "ingress"
  ethertype         = each.value.ethertype
  protocol          = "tcp"
  port_range_min    = each.value.port
  port_range_max    = each.value.port
  remote_ip_prefix  = each.value.cidr
}

resource "openstack_networking_secgroup_rule_v2" "ssh" {
  for_each = toset(var.ssh_allowed_cidrs)

  security_group_id = openstack_networking_secgroup_v2.this.id
  direction         = "ingress"
  ethertype         = strcontains(each.value, ":") ? "IPv6" : "IPv4"
  protocol          = "tcp"
  port_range_min    = 22
  port_range_max    = 22
  remote_ip_prefix  = each.value
}

# The public address lives on this port, not on the instance, so a rebuilt VM
# keeps it. `tofu destroy` refuses while it exists; that is intended (runbook
# §13.5: `./run.sh vm destroy-instance` removes the instance and keeps it).
resource "openstack_networking_port_v2" "public" {
  count = var.persistent_port ? 1 : 0

  name               = "${var.name}-public"
  network_id         = data.openstack_networking_network_v2.public.id
  security_group_ids = [openstack_networking_secgroup_v2.this.id]
  admin_state_up     = true

  lifecycle {
    prevent_destroy = true
  }
}

resource "openstack_compute_instance_v2" "this" {
  name       = var.name
  flavor_id  = data.openstack_compute_flavor_v2.this.id
  image_id   = data.openstack_images_image_v2.ubuntu.id
  key_pair   = openstack_compute_keypair_v2.this.name
  depends_on = [module.sizing]

  # With a persistent port, the port carries the security group.
  security_groups = var.persistent_port ? null : [openstack_networking_secgroup_v2.this.name]

  network {
    port = var.persistent_port ? openstack_networking_port_v2.public[0].id : null
    uuid = var.persistent_port ? null : data.openstack_networking_network_v2.public.id
  }

  metadata = {
    purpose = "axiam-oidf-certification-and-showcase"
  }

  # A newer Ubuntu image must never replace a running IdP on the next apply.
  lifecycle {
    ignore_changes = [image_id]
  }
}
