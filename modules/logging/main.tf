##############################################################################
# modules/logging/main.tf
# Configures WAFv2 log delivery to a Kinesis Data Firehose stream.
#
# Security Architecture Note:
# All WAF logs are streamed to Kinesis Firehose, enabling:
#   - Real-time threat analysis (via downstream Lambda or OpenSearch)
#   - Long-term SIEM ingestion (Splunk, Datadog, Security Lake)
#   - Incident response forensics (S3 archival via Firehose)
#
# PII Compliance:
# Authorization and Cookie headers are redacted by default to prevent
# credential exposure in log storage. Extend 'redacted_fields' as needed.
#
# AWS Requirement:
# The Kinesis Firehose stream name MUST be prefixed with 'aws-waf-logs-'.
# This is enforced in variables.tf validation.
##############################################################################

resource "aws_wafv2_web_acl_logging_configuration" "main" {
  log_destination_configs = [var.firehose_stream_arn]
  resource_arn            = var.web_acl_arn

  # ── Redacted Fields: PII & Credential Protection ─────────────────────────
  # Sensitive HTTP headers are stripped before log transmission to prevent
  # credential leakage in Firehose/S3/SIEM storage.
  dynamic "redacted_fields" {
    for_each = var.redacted_fields
    content {
      dynamic "single_header" {
        for_each = redacted_fields.value.field_type == "SINGLE_HEADER" ? [1] : []
        content {
          name = lower(redacted_fields.value.field_name)
        }
      }
      dynamic "method" {
        for_each = redacted_fields.value.field_type == "METHOD" ? [1] : []
        content {}
      }
      dynamic "uri_path" {
        for_each = redacted_fields.value.field_type == "URI_PATH" ? [1] : []
        content {}
      }
      dynamic "query_string" {
        for_each = redacted_fields.value.field_type == "QUERY_STRING" ? [1] : []
        content {}
      }
    }
  }

  # ── Logging Filter: Focus on Blocked Requests ─────────────────────────────
  # Log ALL requests (ALLOW + BLOCK) for full visibility.
  # Switch to filter only BLOCK actions in high-volume production environments
  # to reduce Firehose PUT costs.
  logging_filter {
    default_behavior = "KEEP"

    filter {
      behavior = "KEEP"
      requirement = "MEETS_ANY"

      condition {
        action_condition {
          action = "BLOCK"
        }
      }

      condition {
        action_condition {
          action = "COUNT"
        }
      }
    }
  }
}
