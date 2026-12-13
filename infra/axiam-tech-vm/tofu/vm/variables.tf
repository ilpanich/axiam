variable "name" {
  description = "Instance name, and the prefix of the key pair, security group and port."
  type        = string
  default     = "axiam-tech"
}

variable "flavor_name" {
  description = "Exact name from `openstack flavor list`. Runbook §2.2: 2 vCPU, 4 GB, 20 GB local disk."
  type        = string
  default     = "a2_ram4_disk20_perf1"
}

variable "min_ram_mib" {
  description = <<-EOT
    The plan refuses a flavor with less RAM. With a manually unsealed Vault, an
    OOM kill restarts Vault sealed and the IdP stays down until a human unseals
    it (runbook §2.2). Lower it only for a deliberate throwaway test.
  EOT
  type        = number
  default     = 4096
}

variable "min_disk_gb" {
  description = "The plan refuses a flavor with a smaller local disk. This module does not boot from a volume."
  type        = number
  default     = 20
}

variable "image_name_regex" {
  description = "Must match an Ubuntu 24.04 LTS image: the runbook's commands are written for it."
  type        = string
  default     = "^Ubuntu 24\\.04"
}

variable "network_name" {
  description = "The public network (`openstack network list`); ext-net1 on Infomaniak."
  type        = string
  default     = "ext-net1"
}

variable "persistent_port" {
  description = <<-EOT
    true: the public address lives on a Neutron port that outlives the instance
    (prevent_destroy), so a rebuilt VM keeps it and the DNS never changes.
    false: attach the instance to the network directly, for a cloud that refuses
    ports on its provider network (runbook §4.1); a rebuilt VM then gets a new
    address. Record which one the first apply used.
  EOT
  type        = bool
  default     = true
}

variable "ssh_public_key_path" {
  description = "Public key installed for the image's default user (ubuntu)."
  type        = string
  default     = "~/.ssh/id_ed25519.pub"
}

variable "ssh_allowed_cidrs" {
  description = "Your own address(es), e.g. [\"203.0.113.7/32\"] (`curl -fsS https://ifconfig.me`). Never 0.0.0.0/0."
  type        = list(string)

  validation {
    condition = length(var.ssh_allowed_cidrs) > 0 && alltrue([
      for c in var.ssh_allowed_cidrs : can(cidrhost(c, 0)) && c != "0.0.0.0/0" && c != "::/0"
    ])
    error_message = "ssh_allowed_cidrs needs at least one specific CIDR, and never 0.0.0.0/0 or ::/0."
  }
}
