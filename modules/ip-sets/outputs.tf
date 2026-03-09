##############################################################################
# modules/ip-sets/outputs.tf
##############################################################################

output "ipv4_set_arn" {
  description = "ARN of the IPv4 block-list IP set."
  value       = aws_wafv2_ip_set.blocked_v4.arn
}

output "ipv6_set_arn" {
  description = "ARN of the IPv6 block-list IP set."
  value       = aws_wafv2_ip_set.blocked_v6.arn
}

output "ipv4_set_id" {
  description = "ID of the IPv4 block-list IP set."
  value       = aws_wafv2_ip_set.blocked_v4.id
}

output "ipv6_set_id" {
  description = "ID of the IPv6 block-list IP set."
  value       = aws_wafv2_ip_set.blocked_v6.id
}
