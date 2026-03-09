##############################################################################
# main.tf — Automated Cloud Edge Defense
# Root module: Assembles the Web ACL from child modules
#
# Scope Logic (ternary):
#   var.is_cloudfront = true  → "CLOUDFRONT"  (for CloudFront distributions)
#   var.is_cloudfront = false → "REGIONAL"    (for ALB, API Gateway, AppSync)
##############################################################################

locals {
  scope      = var.is_cloudfront ? "CLOUDFRONT" : "REGIONAL"
  name_prefix = "${var.web_acl_name}-${var.environment}"
}

# ─────────────────────────────────────────────────────────────────────────────
# Module: Custom IP Sets (highest priority — evaluated first)
# ─────────────────────────────────────────────────────────────────────────────
module "ip_sets" {
  source = "./modules/ip-sets"

  name_prefix          = local.name_prefix
  scope                = local.scope
  blocked_ips_v4       = var.blocked_ip_addresses_v4
  blocked_ips_v6       = var.blocked_ip_addresses_v6
}

# ─────────────────────────────────────────────────────────────────────────────
# Module: Custom Regex Pattern Sets (directory traversal / path injection)
# ─────────────────────────────────────────────────────────────────────────────
module "regex_patterns" {
  source = "./modules/regex-patterns"

  name_prefix = local.name_prefix
  scope       = local.scope
}

# ─────────────────────────────────────────────────────────────────────────────
# Core Resource: AWS WAFv2 Web ACL
# Default Action: BLOCK — deny-all posture (zero-trust edge)
# Rules are evaluated in ascending priority order (lower number = higher priority)
# ─────────────────────────────────────────────────────────────────────────────
resource "aws_wafv2_web_acl" "main" {
  name        = local.name_prefix
  description = "Automated Cloud Edge Defense WAF — ${local.scope} scope, ${var.environment} environment."
  scope       = local.scope

  # Zero-trust default: block all traffic unless explicitly permitted by rules
  default_action {
    block {}
  }

  # ── PRIORITY 1: Custom IP Block List ──────────────────────────────────────
  # Known-bad IPs sourced from threat intelligence feeds or incident response.
  # Evaluated first for lowest latency on known attackers.
  # WCU: 1 (IP set match is the cheapest possible rule)
  dynamic "rule" {
    for_each = length(var.blocked_ip_addresses_v4) > 0 || length(var.blocked_ip_addresses_v6) > 0 ? [1] : []
    content {
      name     = "CustomIPBlockList"
      priority = 1

      action {
        block {}
      }

      statement {
        or_statement {
          dynamic "statement" {
            for_each = length(var.blocked_ip_addresses_v4) > 0 ? [1] : []
            content {
              ip_set_reference_statement {
                arn = module.ip_sets.ipv4_set_arn
              }
            }
          }
          dynamic "statement" {
            for_each = length(var.blocked_ip_addresses_v6) > 0 ? [1] : []
            content {
              ip_set_reference_statement {
                arn = module.ip_sets.ipv6_set_arn
              }
            }
          }
        }
      }

      visibility_config {
        cloudwatch_metrics_enabled = true
        metric_name                = "${local.name_prefix}-CustomIPBlockList"
        sampled_requests_enabled   = true
      }
    }
  }

  # ── PRIORITY 10: AWS IP Reputation List ───────────────────────────────────
  # Blocks IPs flagged by AWS threat intelligence (botnets, TOR exit nodes,
  # known scanners). Evaluated before common rules for efficiency.
  # WCU: 25
  rule {
    name     = "AWSManagedRulesAmazonIpReputationList"
    priority = 10

    override_action {
      dynamic "none" {
        for_each = var.rule_override_action == "none" ? [1] : []
        content {}
      }
      dynamic "count" {
        for_each = var.rule_override_action == "count" ? [1] : []
        content {}
      }
    }

    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesAmazonIpReputationList"
        vendor_name = "AWS"
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "${local.name_prefix}-IPReputation"
      sampled_requests_enabled   = true
    }
  }

  # ── PRIORITY 20: AWS Core Rule Set (CRS) ──────────────────────────────────
  # Baseline OWASP protection: SQLi, XSS, RFI, LFI, command injection,
  # HTTP protocol violations. Industry-standard first line of defense.
  # WCU: 700
  rule {
    name     = "AWSManagedRulesCommonRuleSet"
    priority = 20

    override_action {
      dynamic "none" {
        for_each = var.rule_override_action == "none" ? [1] : []
        content {}
      }
      dynamic "count" {
        for_each = var.rule_override_action == "count" ? [1] : []
        content {}
      }
    }

    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesCommonRuleSet"
        vendor_name = "AWS"
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "${local.name_prefix}-CommonRuleSet"
      sampled_requests_enabled   = true
    }
  }

  # ── PRIORITY 30: Known Bad Inputs ─────────────────────────────────────────
  # Blocks requests with patterns associated with exploitation of Log4SHELL,
  # OGNL injection, and other known CVE payloads.
  # WCU: 200
  rule {
    name     = "AWSManagedRulesKnownBadInputsRuleSet"
    priority = 30

    override_action {
      dynamic "none" {
        for_each = var.rule_override_action == "none" ? [1] : []
        content {}
      }
      dynamic "count" {
        for_each = var.rule_override_action == "count" ? [1] : []
        content {}
      }
    }

    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesKnownBadInputsRuleSet"
        vendor_name = "AWS"
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "${local.name_prefix}-KnownBadInputs"
      sampled_requests_enabled   = true
    }
  }

  # ── PRIORITY 40: Bot Control (Common Bots) ────────────────────────────────
  # Manages common automated clients: scrapers, crawlers, vulnerability scanners.
  # Using COMMON category (Targeted is 360+ WCU). Allows legitimate bots
  # like Googlebot while blocking malicious automation.
  # WCU: 50
  rule {
    name     = "AWSManagedRulesBotControlRuleSet"
    priority = 40

    override_action {
      dynamic "none" {
        for_each = var.rule_override_action == "none" ? [1] : []
        content {}
      }
      dynamic "count" {
        for_each = var.rule_override_action == "count" ? [1] : []
        content {}
      }
    }

    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesBotControlRuleSet"
        vendor_name = "AWS"

        managed_rule_group_configs {
          aws_managed_rules_bot_control_rule_set {
            inspection_level = "COMMON"
          }
        }
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "${local.name_prefix}-BotControl"
      sampled_requests_enabled   = true
    }
  }

  # ── PRIORITY 50: Custom Directory Traversal / Path Injection ──────────────
  # Inspects URI path for LFI/path traversal indicators not caught by CRS.
  # Targets sequences like: ../../etc/passwd, /proc/self/environ, /etc/shadow.
  # WCU: 10 (regex match on URI component)
  rule {
    name     = "CustomDirectoryTraversalBlock"
    priority = 50

    action {
      block {}
    }

    statement {
      regex_pattern_set_reference_statement {
        arn = module.regex_patterns.traversal_pattern_set_arn

        field_to_match {
          uri_path {}
        }

        text_transformation {
          priority = 0
          type     = "URL_DECODE"
        }

        text_transformation {
          priority = 1
          type     = "LOWERCASE"
        }
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "${local.name_prefix}-DirectoryTraversal"
      sampled_requests_enabled   = true
    }
  }

  # ── Global Visibility Config ───────────────────────────────────────────────
  visibility_config {
    cloudwatch_metrics_enabled = true
    metric_name                = "${local.name_prefix}-WebACL"
    sampled_requests_enabled   = true
  }

  tags = merge(var.tags, {
    Name  = local.name_prefix
    Scope = local.scope
  })
}

# ─────────────────────────────────────────────────────────────────────────────
# Module: WAF Logging → Kinesis Firehose
# ─────────────────────────────────────────────────────────────────────────────
module "logging" {
  source = "./modules/logging"

  count = var.enable_logging ? 1 : 0

  web_acl_arn         = aws_wafv2_web_acl.main.arn
  firehose_stream_arn = var.firehose_stream_arn
  redacted_fields     = var.logging_redacted_fields
}
