##############################################################################
# outputs.tf — Root Module Outputs
##############################################################################

output "web_acl_arn" {
  description = "ARN of the WAFv2 Web ACL. Associate this with your CloudFront distribution or ALB."
  value       = aws_wafv2_web_acl.main.arn
}

output "web_acl_id" {
  description = "Unique identifier of the WAFv2 Web ACL."
  value       = aws_wafv2_web_acl.main.id
}

output "web_acl_name" {
  description = "Name of the WAFv2 Web ACL as deployed."
  value       = aws_wafv2_web_acl.main.name
}

output "web_acl_capacity" {
  description = "Current WCU (Web ACL Capacity Unit) consumption. Monitor this against the 1,500 WCU limit."
  value       = aws_wafv2_web_acl.main.capacity
}

output "web_acl_scope" {
  description = "Scope of the Web ACL: CLOUDFRONT or REGIONAL."
  value       = var.is_cloudfront ? "CLOUDFRONT" : "REGIONAL"
}

output "custom_ip_set_arn_v4" {
  description = "ARN of the custom IPv4 block-list IP set."
  value       = module.ip_sets.ipv4_set_arn
}

output "custom_ip_set_arn_v6" {
  description = "ARN of the custom IPv6 block-list IP set."
  value       = module.ip_sets.ipv6_set_arn
}

output "directory_traversal_regex_arn" {
  description = "ARN of the custom regex pattern set for directory traversal detection."
  value       = module.regex_patterns.traversal_pattern_set_arn
}
