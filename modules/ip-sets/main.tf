##############################################################################
# modules/ip-sets/main.tf
# Creates WAFv2 IP sets for custom block-listing of known malicious IP ranges.
# These are evaluated at Priority 1 (highest) in the Web ACL.
##############################################################################

resource "aws_wafv2_ip_set" "blocked_v4" {
  name               = "${var.name_prefix}-blocked-ipv4"
  description        = "Custom IPv4 block list — known malicious IPs and threat intelligence feeds."
  scope              = var.scope
  ip_address_version = "IPV4"
  addresses          = var.blocked_ips_v4

  tags = {
    Name    = "${var.name_prefix}-blocked-ipv4"
    Purpose = "ThreatIntelligence-BlockList"
  }
}

resource "aws_wafv2_ip_set" "blocked_v6" {
  name               = "${var.name_prefix}-blocked-ipv6"
  description        = "Custom IPv6 block list — known malicious IPs and threat intelligence feeds."
  scope              = var.scope
  ip_address_version = "IPV6"
  addresses          = var.blocked_ips_v6

  tags = {
    Name    = "${var.name_prefix}-blocked-ipv6"
    Purpose = "ThreatIntelligence-BlockList"
  }
}
