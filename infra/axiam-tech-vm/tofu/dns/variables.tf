variable "zone_id" {
  description = "The axiam.tech zone ID: Cloudflare dashboard → axiam.tech → Overview, right column. Not a secret."
  type        = string

  validation {
    condition     = can(regex("^[0-9a-f]{32}$", var.zone_id))
    error_message = "zone_id is the 32-hex-character Zone ID from the zone's Overview page."
  }
}

variable "zone_name" {
  type    = string
  default = "axiam.tech"
}

variable "ipv4" {
  description = "The VM's public IPv4 (../vm output ipv4). run.sh passes it."
  type        = string

  validation {
    condition     = can(cidrhost("${var.ipv4}/32", 0)) && !strcontains(var.ipv4, ":")
    error_message = "ipv4 must be one IPv4 address."
  }
}

variable "publish_apex" {
  description = "Also point axiam.tech and www.axiam.tech at the VM (Caddy redirects them to the website)."
  type        = bool
  default     = true
}

variable "ca" {
  description = <<-EOT
    The CA allowed to issue for the zone (the CAA record): "letsencrypt" or
    "sectigo", matching the TLS option chosen in runbook §7. null: publish no
    CAA record yet. Cloudflare adds CAA entries for its own CAs while
    Universal SSL is on, whatever this says (runbook §6).
  EOT
  type        = string
  default     = null

  validation {
    condition     = var.ca == null || contains(["letsencrypt", "sectigo"], coalesce(var.ca, "-"))
    error_message = "ca is \"letsencrypt\", \"sectigo\" or null."
  }
}

variable "caa_iodef" {
  description = "Where CAs report refused requests, e.g. \"mailto:security@axiam.tech\". null: no iodef record."
  type        = string
  default     = null
}

variable "ttl" {
  description = "Record TTL in seconds. 300 until the runbook's §10 checks pass, then raise it (1 = Cloudflare's 'auto')."
  type        = number
  default     = 300
}
