locals {
  ips = (var.persistent_port
    ? openstack_networking_port_v2.public[0].all_fixed_ips
    : [for n in openstack_compute_instance_v2.this.network : n.fixed_ip_v4 if n.fixed_ip_v4 != ""]
  )
  ipv4 = one([for ip in local.ips : ip if !strcontains(ip, ":")])
  ipv6 = (var.persistent_port
    ? try(one([for ip in local.ips : ip if strcontains(ip, ":")]), null)
    : try(one([for n in openstack_compute_instance_v2.this.network : n.fixed_ip_v6 if n.fixed_ip_v6 != ""]), null)
  )
}

output "ipv4" {
  description = "The public IPv4 address. ../dns publishes it."
  value       = local.ipv4
}

output "ipv6" {
  description = "The public IPv6 address. Deliberately NOT published for id.axiam.tech (runbook §1.4)."
  value       = local.ipv6
}

output "ssh" {
  value = "ssh ubuntu@${local.ipv4}"
}

output "instance_id" {
  value = openstack_compute_instance_v2.this.id
}

output "host_facts" {
  description = "For the operator notes and the showcase footprint (runbook §10.3)."
  value = {
    flavor          = var.flavor_name
    vcpus           = data.openstack_compute_flavor_v2.this.vcpus
    ram_mib         = data.openstack_compute_flavor_v2.this.ram
    disk_gb         = data.openstack_compute_flavor_v2.this.disk
    image_id        = data.openstack_images_image_v2.ubuntu.id
    persistent_port = var.persistent_port
  }
}
