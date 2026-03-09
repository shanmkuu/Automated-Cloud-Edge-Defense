##############################################################################
# General Configuration
##############################################################################

variable "aws_region" {
  type        = string
  description = "AWS region for deployment. For CloudFront-scoped WAFs, resources must be deployed in us-east-1."
  default     = "us-east-1"

  validation {
    condition     = can(regex("^[a-z]{2}-[a-z]+-[0-9]$", var.aws_region))
    error_message = "The aws_region must be a valid AWS region identifier (e.g. 'us-east-1')."
  }
}

variable "environment" {
  type        = string
  description = "Deployment environment label (e.g., dev, staging, prod). Used for tagging and naming."

  validation {
    condition     = contains(["dev", "staging", "prod"], var.environment)
    error_message = "The environment must be one of: dev, staging, prod."
  }
}

variable "web_acl_name" {
  type        = string
  description = "Name prefix for the Web ACL and associated resources."
  default     = "automated-cloud-edge-defense"

  validation {
    condition     = length(var.web_acl_name) >= 3 && length(var.web_acl_name) <= 64
    error_message = "The web_acl_name must be between 3 and 64 characters."
  }
}

##############################################################################
# Scope Configuration
# Use 'is_cloudfront = true' for CloudFront distributions.
# Use 'is_cloudfront = false' for Application Load Balancers (ALB), API Gateway, etc.
# NOTE: CloudFront-scope WAFs MUST be deployed in us-east-1.
##############################################################################

variable "is_cloudfront" {
  type        = bool
  description = "Toggle WAF scope. Set to 'true' for CloudFront (global), 'false' for Regional (ALB, API Gateway, AppSync)."
  default     = false
}

##############################################################################
# Logging Configuration
##############################################################################

variable "firehose_stream_arn" {
  type        = string
  description = "ARN of the Kinesis Firehose Delivery Stream for WAF log ingestion. Must start with 'aws-waf-logs-'."

  validation {
    condition     = can(regex("^arn:aws[a-z-]*:firehose:[a-z0-9-]+:[0-9]{12}:deliverystream/aws-waf-logs-.+$", var.firehose_stream_arn))
    error_message = "The firehose_stream_arn must be a valid Kinesis Firehose ARN and the stream name MUST start with 'aws-waf-logs-' (AWS requirement)."
  }
}

variable "enable_logging" {
  type        = bool
  description = "Enable WAF logging to Kinesis Firehose. Disable only in dev environments when no Firehose stream is available."
  default     = true
}

variable "logging_redacted_fields" {
  type = list(object({
    field_type = string
    field_name = optional(string)
  }))
  description = "List of HTTP request fields to redact from WAF logs for PII compliance. Supported field_types: METHOD, URI_PATH, QUERY_STRING, SINGLE_HEADER (requires field_name)."
  default = [
    {
      field_type = "SINGLE_HEADER"
      field_name = "authorization"
    },
    {
      field_type = "SINGLE_HEADER"
      field_name = "cookie"
    }
  ]
}

##############################################################################
# IP Set Configuration
##############################################################################

variable "blocked_ip_addresses_v4" {
  type        = list(string)
  description = "List of IPv4 CIDR ranges to explicitly block at the WAF level. Evaluated before managed rules."
  default     = []

  validation {
    condition     = alltrue([for cidr in var.blocked_ip_addresses_v4 : can(cidrhost(cidr, 0))])
    error_message = "All entries in blocked_ip_addresses_v4 must be valid IPv4 CIDR notation (e.g., '192.168.1.0/24')."
  }
}

variable "blocked_ip_addresses_v6" {
  type        = list(string)
  description = "List of IPv6 CIDR ranges to explicitly block at the WAF level."
  default     = []

  validation {
    condition     = alltrue([for cidr in var.blocked_ip_addresses_v6 : can(cidrhost(cidr, 0))])
    error_message = "All entries in blocked_ip_addresses_v6 must be valid IPv6 CIDR notation."
  }
}

##############################################################################
# Rule Priority & Tuning
##############################################################################

variable "rule_override_action" {
  type        = string
  description = "Override action for AWS Managed Rule Groups during testing. Use 'none' for Block mode (production), 'count' for Count mode (tuning/testing)."
  default     = "none"

  validation {
    condition     = contains(["none", "count"], var.rule_override_action)
    error_message = "The rule_override_action must be either 'none' (block) or 'count' (observe-only mode)."
  }
}

variable "tags" {
  type        = map(string)
  description = "Additional resource tags to merge with the default tag set."
  default     = {}
}
