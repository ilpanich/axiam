# The sizing rule of claude_dev/axiam-tech-vm-runbook.md §2.2, as plain inputs,
# so `tofu test` can exercise it without a cloud (the flavor data source's
# ram/disk are filled in by the provider on read and cannot be mocked).

variable "flavor_name" {
  type = string
}

variable "ram_mib" {
  type = number
}

variable "disk_gb" {
  type = number
}

variable "min_ram_mib" {
  type = number
}

variable "min_disk_gb" {
  type = number
}

resource "terraform_data" "gate" {
  input = {
    ram_mib = var.ram_mib
    disk_gb = var.disk_gb
  }

  lifecycle {
    precondition {
      condition     = var.ram_mib >= var.min_ram_mib
      error_message = "Flavor ${var.flavor_name} has ${var.ram_mib} MiB RAM; at least ${var.min_ram_mib} MiB is required. An OOM kill restarts Vault sealed (axiam-tech-vm-runbook.md §2.2)."
    }
    precondition {
      condition     = var.disk_gb >= var.min_disk_gb
      error_message = "Flavor ${var.flavor_name} has a ${var.disk_gb} GB local disk; at least ${var.min_disk_gb} GB is required, and this module does not boot from a volume."
    }
  }
}
