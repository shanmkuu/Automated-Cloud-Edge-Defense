##############################################################################
# modules/regex-patterns/outputs.tf
##############################################################################

output "traversal_pattern_set_arn" {
  description = "ARN of the directory traversal regex pattern set. Reference this in WAF rules."
  value       = aws_wafv2_regex_pattern_set.directory_traversal.arn
}

output "traversal_pattern_set_id" {
  description = "ID of the directory traversal regex pattern set."
  value       = aws_wafv2_regex_pattern_set.directory_traversal.id
}
