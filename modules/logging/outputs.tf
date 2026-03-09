##############################################################################
# modules/logging/outputs.tf
##############################################################################

output "logging_configuration_id" {
  description = "ID of the WAFv2 logging configuration resource."
  value       = aws_wafv2_web_acl_logging_configuration.main.id
}
