##############################################################################
# modules/regex-patterns/main.tf
# Creates WAFv2 Regex Pattern Sets for detecting path/directory traversal
# and Local File Inclusion (LFI) attack patterns in URI strings.
#
# Patterns target:
#   ../     — Unix/Windows directory traversal sequences
#   ..\     — Windows-style traversal
#   etc/passwd, etc/shadow — Unix credential file access attempts
#   proc/self/environ — Linux process environment disclosure
#   /boot.ini, win.ini, system32 — Windows system file access
#   %2e%2e  — URL-encoded traversal (%2e = '.')
#   ....//  — Double-slashing to bypass naive filters
##############################################################################

locals {
  base_traversal_patterns = [
    "\\.\\./",                          # ../
    "\\.\\.\\\\",                       # ..\
    "etc/passwd",                       # Unix credential file
    "etc/shadow",                       # Unix shadow password file
    "proc/self/environ",                # Linux process environment
    "proc/self/cmdline",                # Linux process command line
    "/boot\\.ini",                      # Windows boot config
    "win\\.ini",                        # Windows INI file
    "system32/",                        # Windows system directory
    "%2e%2e%2f",                        # URL-encoded ../
    "%2e%2e/",                          # Partially encoded ../
    "\\.\\.%2f",                        # Mixed-encoded ../
    "\\.\\./\\.\\./"                    # Chained traversal ../../
  ]
}

resource "aws_wafv2_regex_pattern_set" "directory_traversal" {
  name        = "${var.name_prefix}-directory-traversal"
  description = "Detects path traversal (LFI) attack patterns in URI components. Covers encoded and chained variants."
  scope       = var.scope

  dynamic "regular_expression" {
    for_each = concat(local.base_traversal_patterns, var.extra_traversal_patterns)
    content {
      regex_string = regular_expression.value
    }
  }

  tags = {
    Name       = "${var.name_prefix}-directory-traversal"
    RuleType   = "CustomRegex"
    OWASPRef   = "A01:2021-BrokenAccessControl"
    Technique  = "LFI-PathTraversal"
  }
}
