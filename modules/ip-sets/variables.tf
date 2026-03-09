##############################################################################
# modules/ip-sets/variables.tf
##############################################################################

variable "name_prefix" {
  type        = string
  description = "Naming prefix for IP set resources (e.g., 'edge-defense-prod')."
}

variable "scope" {
  type        = string
  description = "WAF scope: 'CLOUDFRONT' or 'REGIONAL'."

  validation {
    condition     = contains(["CLOUDFRONT", "REGIONAL"], var.scope)
    error_message = "scope must be either 'CLOUDFRONT' or 'REGIONAL'."
  }
}

variable "blocked_ips_v4" {
  type        = list(string)
  description = "List of IPv4 CIDR ranges to block."
  default     = []
}

variable "blocked_ips_v6" {
  type        = list(string)
  description = "List of IPv6 CIDR ranges to block."
  default     = []
}
