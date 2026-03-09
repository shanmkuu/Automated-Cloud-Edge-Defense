# 🛡️ Automated Cloud Edge Defense

> **Production-grade AWS WAFv2 infrastructure as code** — modular, audited, and continuously scanned.

[![Security Scan](https://github.com/shanmkuu/Automated-Cloud-Edge-Defense/actions/workflows/security-scan.yml/badge.svg)](https://github.com/shanmkuu/Automated-Cloud-Edge-Defense/actions/workflows/security-scan.yml)
[![tfsec](https://img.shields.io/badge/security-tfsec-blue)](https://github.com/aquasecurity/tfsec)
[![checkov](https://img.shields.io/badge/compliance-checkov-green)](https://github.com/bridgecrewio/checkov)
[![Terraform](https://img.shields.io/badge/terraform-%3E%3D1.5.0-7B42BC)](https://www.terraform.io/)
[![AWS WAFv2](https://img.shields.io/badge/AWS-WAFv2-FF9900)](https://docs.aws.amazon.com/waf/)

---

## 🏗️ Architecture Overview

```
┌─────────────────────────────────────────────────────────────────────┐
│                     Internet Traffic                                │
└────────────────────────┬────────────────────────────────────────────┘
                         │
              ┌──────────▼──────────┐
              │   AWS WAFv2 Web ACL │  ← This Repository
              │                     │
              │  P1: Custom IP List │  WCU: 1
              │  P10: IP Reputation │  WCU: 25
              │  P20: Core Rule Set │  WCU: 700
              │  P30: Known Bad In. │  WCU: 200
              │  P40: Bot Control   │  WCU: 50
              │  P50: Dir Traversal │  WCU: 10
              │                     │
              │  Default: BLOCK ALL │
              └──────┬──────────────┘
                     │  WAF Logs
                     ▼
         ┌───────────────────────┐
         │  Kinesis Data Firehose│──→ S3 / OpenSearch / SIEM
         └───────────────────────┘
                     │
         ┌───────────▼───────────┐
         │  ALB or CloudFront    │  (REGIONAL / CLOUDFRONT scope)
         └───────────────────────┘
```

**Modules:**
| Module | Purpose |
|---|---|
| `modules/ip-sets` | Custom IPv4/IPv6 threat-intelligence block lists |
| `modules/regex-patterns` | Path traversal & LFI pattern detection |
| `modules/logging` | Kinesis Firehose WAF log delivery with PII redaction |

---

## 🚀 Quick Start

### Prerequisites
- Terraform `>= 1.5.0`
- AWS CLI configured with appropriate IAM permissions
- A Kinesis Firehose stream named `aws-waf-logs-*` (required by AWS)

### Deploy

```bash
# 1. Clone the repository
git clone https://github.com/shanmkuu/Automated-Cloud-Edge-Defense.git
cd Automated-Cloud-Edge-Defense

# 2. Configure variables
cp terraform.tfvars.example terraform.tfvars
# Edit terraform.tfvars with your values

# 3. Initialize and review
terraform init
terraform plan

# 4. Apply
terraform apply
```

### Scope Toggle (ALB vs. CloudFront)

A single variable controls whether the WAF protects an **Application Load Balancer** (Regional) or a **CloudFront distribution** (Global):

```hcl
# terraform.tfvars

# For ALB, API Gateway, AppSync:
is_cloudfront = false   # scope = "REGIONAL"

# For CloudFront (must deploy in us-east-1):
is_cloudfront = true    # scope = "CLOUDFRONT"
```

**Ternary Logic in `main.tf`:**
```hcl
locals {
  scope = var.is_cloudfront ? "CLOUDFRONT" : "REGIONAL"
}
```

> ⚠️ **CloudFront WAFs must be deployed in `us-east-1`**. Set `aws_region = "us-east-1"` when `is_cloudfront = true`.

---

## 🎯 Threat Model: OWASP Top 10 Mapping

The following table maps each WAF rule to the OWASP Top 10 (2021) threats it mitigates.

| Priority | Rule | OWASP Category | Threats Mitigated |
|:---:|---|---|---|
| 1 | **Custom IP Block List** | A07: Identification & Authentication Failures | Blocks known attacker IPs, TOR exit nodes, credential-stuffing infrastructure |
| 10 | **AWSManagedRulesAmazonIpReputationList** | A07: Identification & Authentication Failures | Botnet C&C IPs, AWS-confirmed malicious hosts, anonymous proxy ranges |
| 20 | **AWSManagedRulesCommonRuleSet** | A03: Injection | SQL injection (SQLi), Cross-Site Scripting (XSS), OS command injection, HTTP protocol violations |
| 20 | **AWSManagedRulesCommonRuleSet** | A05: Security Misconfiguration | Large body/header attacks, HTTP method restrictions, response splitting |
| 20 | **AWSManagedRulesCommonRuleSet** | A06: Vulnerable & Outdated Components | Web shell upload attempts, generic exploit patterns |
| 30 | **AWSManagedRulesKnownBadInputsRuleSet** | A09: Security Logging & Monitoring Failures | Log4Shell (CVE-2021-44228), OGNL injection, JavaDeserializtion patterns |
| 30 | **AWSManagedRulesKnownBadInputsRuleSet** | A03: Injection | SSRF patterns, XXE attack payloads |
| 40 | **AWSManagedRulesBotControlRuleSet** | A04: Insecure Design | Credential stuffing bots, account enumeration, automated scraping |
| 40 | **AWSManagedRulesBotControlRuleSet** | A07: Identification & Authentication Failures | Automated login brute-force, credential spraying bots |
| 50 | **Custom: DirectoryTraversalBlock** | A01: Broken Access Control | Path traversal (`../`), Local File Inclusion (LFI), `/etc/passwd`, `/proc/self/environ` access |
| Default | **Default Action: BLOCK** | A05: Security Misconfiguration | Implicit-deny baseline — blocks all traffic not explicitly permitted |

---

## 🧪 False Positive Mitigation: Count Mode Testing

Blindly enabling rules in **Block mode** can disrupt legitimate traffic (false positives). The correct DevSecOps workflow is:

### Phase 1: Audit in Count Mode

Set the override action to `count` before deploying to production:

```hcl
# terraform.tfvars
rule_override_action = "count"
```

This causes all managed rule groups to **count** (log) matches without blocking. Your application continues to function normally.

### Phase 2: Analyze CloudWatch Metrics

Monitor the CloudWatch metrics for each rule during a representative traffic window (minimum: 48 hours):

```bash
# View sampled requests for a specific rule in Count mode
aws wafv2 get-sampled-requests \
  --web-acl-arn <YOUR_WEB_ACL_ARN> \
  --rule-metric-name "automated-cloud-edge-defense-prod-CommonRuleSet" \
  --scope REGIONAL \
  --time-window StartTime=$(date -d '24 hours ago' +%s),EndTime=$(date +%s) \
  --max-items 100
```

### Phase 3: Tune Before Blocking

If a rule is producing false positives, you can exclude specific rule IDs from a managed group:

```hcl
# Example: Exclude a specific rule that causes false positives
managed_rule_group_statement {
  name        = "AWSManagedRulesCommonRuleSet"
  vendor_name = "AWS"

  rule_action_override {
    action_to_use {
      count {}   # Override just this one sub-rule to count mode
    }
    name = "SizeRestrictions_BODY"  # The problematic rule ID
  }
}
```

> **Common False Positive Culprits in `CommonRuleSet`:**
> - `SizeRestrictions_BODY` — Fires on file uploads or large API payloads
> - `CrossSiteScripting_BODY` — Can trigger on rich text editors (e.g., `<b>`, `<i>` tags)
> - `GenericRFI_QUERYARGUMENTS` — Can trigger on URLs passed as query parameters

### Phase 4: Promote to Block Mode

Once confident in zero false positives:

```hcl
# terraform.tfvars
rule_override_action = "none"   # "none" = use the rule's native Block action
```

```bash
terraform apply  # No-downtime rollout
```

---

## 💰 Cost Optimization: WCU Budget Analysis

AWS WAFv2 bills based on **Web ACL Capacity Units (WCUs)**. The hard limit is **1,500 WCU** per Web ACL. Exceeding it requires splitting rules across multiple Web ACLs.

### WCU Budget Breakdown

| Rule | Type | WCU | Justification |
|---|---|:---:|---|
| Custom IP Block List | IP Set Match | **1** | Cheapest possible rule; evaluated first for max efficiency |
| AWSManagedRulesAmazonIpReputationList | Managed | **25** | High signal-to-noise; blocks TOR, botnets before expensive CRS processing |
| AWSManagedRulesCommonRuleSet | Managed | **700** | Core OWASP coverage. Primary cost driver — justified by breadth |
| AWSManagedRulesKnownBadInputsRuleSet | Managed | **200** | Critical for Log4Shell/CVE coverage; no custom rule can match this |
| AWSManagedRulesBotControlRuleSet (COMMON) | Managed | **50** | COMMON level only (50 WCU vs. TARGETED's 360+ WCU). Sufficient for bot blocking without CAPTCHA overhead |
| Custom Directory Traversal Regex | Regex Match + 2x Transform | **10** | 10 = base regex (2) + URL_DECODE transform (5) + LOWERCASE transform (3) |
| **TOTAL** | | **~986 WCU** | ✅ 34% headroom under the 1,500 WCU limit |

### Rules **Deliberately Excluded** and Why

| Rule Group | WCU Cost | Reason Excluded |
|---|:---:|---|
| AWSManagedRulesSQLiRuleSet | 200 | `CommonRuleSet` already covers generic SQLi with NoUserAgent, Body, QueryArgs rules |
| BotControl: TARGETED level | 360+ | Requires CAPTCHA/Challenge actions; complex UX for API-first architectures |
| AWSManagedRulesAnonymousIpList | 50 | Overlaps heavily with `AmazonIpReputationList`; marginal incremental value |
| AWSManagedRulesWindowsRuleSet | 200 | Unnecessary unless protecting a Windows server backend |
| Rate-Based Rules | 2 | Not included in base config; should be added per-endpoint with `aws_wafv2_web_acl` rule block |

> 💡 **Tip**: You have **514 WCU remaining**. This headroom can absorb a rate-based rule (2 WCU) plus a targeted SQLi rule group if your threat landscape evolves.

---

## 📊 Logging & Incident Response

### Architecture: WAF → Kinesis Firehose → SIEM

```
WAF Logs → Kinesis Firehose → [S3 Archival]
                            → [Lambda Transform] → OpenSearch / Splunk
                            → [Amazon Security Lake] → SIEM / SOC
```

### Kinesis Firehose Setup

AWS WAF requires the Firehose stream name to start with `aws-waf-logs-`:

```bash
# Create the Firehose stream (prerequisite — not managed by this Terraform)
aws firehose create-delivery-stream \
  --delivery-stream-name "aws-waf-logs-edge-defense" \
  --s3-destination-configuration \
    RoleARN=arn:aws:iam::123456789012:role/firehose-waf-role,\
    BucketARN=arn:aws:s3:::your-waf-logs-bucket,\
    Prefix="waf-logs/year=!{timestamp:yyyy}/month=!{timestamp:MM}/day=!{timestamp:dd}/"
```

### Log Structure (Sample)

```json
{
  "timestamp": 1741545600000,
  "formatVersion": 1,
  "webaclId": "arn:aws:wafv2:us-east-1:123456789012:regional/webacl/edge-defense-prod/...",
  "terminatingRuleId": "CustomDirectoryTraversalBlock",
  "terminatingRuleType": "REGULAR",
  "action": "BLOCK",
  "httpSourceId": "alb",
  "httpRequest": {
    "clientIp": "198.51.100.42",
    "country": "XX",
    "uri": "/api/v1/files?path=../../etc/passwd",
    "args": "path=../../etc/passwd",
    "httpMethod": "GET"
  }
}
```

### PII Redaction

`Authorization` and `Cookie` headers are redacted from all logs by default. Extend in `terraform.tfvars`:

```hcl
logging_redacted_fields = [
  { field_type = "SINGLE_HEADER", field_name = "authorization" },
  { field_type = "SINGLE_HEADER", field_name = "cookie" },
  { field_type = "SINGLE_HEADER", field_name = "x-api-key" }  # Add API key header
]
```

---

## 🔄 CI/CD Security Pipeline

Every PR to `main` is automatically scanned by three tools before merging is permitted.

```
PR Opened
    │
    ▼
┌──────────────────────┐
│ terraform fmt -check │ ← Fails on formatting issues
│ terraform validate   │ ← Fails on syntax errors
└──────────┬───────────┘
           │ (passes)
    ┌──────┴──────┐
    ▼             ▼
┌────────┐  ┌──────────┐
│ tfsec  │  │ checkov  │  ← Parallel scans
└────┬───┘  └────┬─────┘
     │           │
     └─────┬─────┘
           ▼
    ┌──────────────┐
    │ Security Gate│ ← Required check for branch protection
    └──────┬───────┘
           │ (passes)
           ▼
     PR Can Merge ✅
```

### What Each Scanner Checks

| Scanner | Focus | Key WAF Checks |
|---|---|---|
| **tfsec** | AWS security misconfigurations | Missing CloudWatch metrics, unlogged Web ACLs, overly permissive scopes |
| **Checkov** | CIS Benchmark compliance | `CKV_AWS_192` (logging enabled), `CKV_AWS_176` (rules defined), `CKV_AWS_207` (metrics enabled) |

### Enabling Branch Protection

In GitHub repository settings → Branches → Add branch rule → `main`:
- ✅ Require status checks to pass before merging
- ✅ Add: `Security Gate (Required)` as required status check

---

## 📋 Variables Reference

| Variable | Type | Default | Description |
|---|---|---|---|
| `aws_region` | `string` | `us-east-1` | AWS deployment region |
| `environment` | `string` | — | `dev` / `staging` / `prod` |
| `web_acl_name` | `string` | `automated-cloud-edge-defense` | Name prefix for WAF resources |
| `is_cloudfront` | `bool` | `false` | `true` → CloudFront scope, `false` → Regional |
| `firehose_stream_arn` | `string` | — | Kinesis Firehose ARN (must start with `aws-waf-logs-`) |
| `enable_logging` | `bool` | `true` | Enable WAF log delivery to Firehose |
| `blocked_ip_addresses_v4` | `list(string)` | `[]` | Custom IPv4 CIDR block list |
| `blocked_ip_addresses_v6` | `list(string)` | `[]` | Custom IPv6 CIDR block list |
| `rule_override_action` | `string` | `none` | `none` = Block, `count` = Observe-only testing mode |
| `tags` | `map(string)` | `{}` | Additional tags merged with defaults |

---

## 📁 Repository Structure

```
Automated-Cloud-Edge-Defense/
├── .github/
│   └── workflows/
│       └── security-scan.yml       # CI/CD: tfsec + Checkov + terraform validate
├── modules/
│   ├── ip-sets/                    # Custom IPv4/IPv6 threat intel block lists
│   │   ├── main.tf
│   │   ├── variables.tf
│   │   └── outputs.tf
│   ├── regex-patterns/             # Directory traversal / LFI detection
│   │   ├── main.tf
│   │   ├── variables.tf
│   │   └── outputs.tf
│   └── logging/                    # Kinesis Firehose WAF log delivery
│       ├── main.tf
│       ├── variables.tf
│       └── outputs.tf
├── main.tf                         # Web ACL + rule assembly
├── variables.tf                    # All input variables with validation
├── outputs.tf                      # Exported resource ARNs and IDs
├── providers.tf                    # AWS provider configuration
├── terraform.tfvars.example        # Example configuration
└── README.md
```

---

## 🔐 Security & Compliance Notes

- **No secrets in code** — All sensitive values pass through Terraform variables; never hardcode ARNs or credentials
- **Least-privilege IAM** — The deploying IAM role/user needs: `wafv2:*`, `firehose:TagDeliveryStream`, `cloudwatch:PutMetricData`
- **State management** — Use a remote backend (S3 + DynamoDB) with encryption at rest for Terraform state
- **Drift detection** — Run `terraform plan` in CI on a schedule to detect out-of-band WAF rule changes

---

## 📜 License

MIT License — See [LICENSE](LICENSE) for details.
