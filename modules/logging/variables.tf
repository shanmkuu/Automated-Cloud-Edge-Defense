##############################################################################
# modules/logging/variables.tf
##############################################################################

variable "web_acl_arn" {
  type        = string
  description = "ARN of the WAFv2 Web ACL to attach logging configuration to."
}

variable "firehose_stream_arn" {
  type        = string
  description = "ARN of the Kinesis Firehose Delivery Stream. Stream name MUST start with 'aws-waf-logs-'."

  validation {
    condition     = can(regex("^arn:aws[a-z-]*:firehose:.+:deliverystream/aws-waf-logs-.+$", var.firehose_stream_arn))
    error_message = "The Kinesis Firehose stream name must start with 'aws-waf-logs-' per AWS WAF requirement."
  }
}

variable "redacted_fields" {
  type = list(object({
    field_type = string
    field_name = optional(string)
  }))
  description = "HTTP request fields to redact from WAF logs (e.g., Authorization header, Cookie)."
  default     = []
}
