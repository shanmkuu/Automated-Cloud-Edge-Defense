##############################################################################
# modules/regex-patterns/variables.tf
##############################################################################

variable "name_prefix" {
  type        = string
  description = "Naming prefix for regex pattern set resources."
}

variable "scope" {
  type        = string
  description = "WAF scope: 'CLOUDFRONT' or 'REGIONAL'."

  validation {
    condition     = contains(["CLOUDFRONT", "REGIONAL"], var.scope)
    error_message = "scope must be either 'CLOUDFRONT' or 'REGIONAL'."
  }
}

variable "extra_traversal_patterns" {
  type        = list(string)
  description = "Additional regex patterns to append to the directory traversal rule set. Use PCRE-compatible syntax."
  default     = []
}
