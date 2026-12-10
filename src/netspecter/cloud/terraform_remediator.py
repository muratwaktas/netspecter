"""
NetSpecter Policy-as-Code & Terraform Remediation Synthesizer.
Automatically generates production-ready, hardened Terraform (.tf) code,
AWS Service Control Policies (SCPs), and GCP Organization Policies to remediate
detected CSPM misconfigurations and CIEM privilege escalation vulnerabilities.
"""

from __future__ import annotations

import logging

from netspecter.cloud.cspm_models import CloudResource
from netspecter.cloud.models import CloudFinding, CloudProvider

logger = logging.getLogger("netspecter.cloud.terraform_remediator")


class TerraformRemediator:
    """Generates hardened Terraform infrastructure-as-code and governance policies."""

    def generate_remediation_bundle(
        self,
        findings: list[CloudFinding],
        resources: list[CloudResource] | None = None,
    ) -> dict[str, str]:
        """
        Synthesize complete remediation package containing Terraform modules and SCPs.

        Args:
            findings: Discovered posture issues and privilege escalation vectors.
            resources: Optional cloud resource metadata.

        Returns:
            Dictionary mapping filenames (e.g. 'aws_s3_hardened.tf') to generated file content.
        """
        bundle: dict[str, str] = {}
        res_map = {r.name: r for r in (resources or [])}

        aws_findings = [f for f in findings if f.provider == CloudProvider.AWS]
        azure_findings = [f for f in findings if f.provider == CloudProvider.AZURE]
        gcp_findings = [f for f in findings if f.provider == CloudProvider.GCP]

        if aws_findings:
            bundle["aws_remediations.tf"] = self._generate_aws_terraform(aws_findings, res_map)
            bundle["aws_security_scps.json"] = self._generate_aws_scp()

        if azure_findings:
            bundle["azure_remediations.tf"] = self._generate_azure_terraform(
                azure_findings, res_map
            )

        if gcp_findings:
            bundle["gcp_remediations.tf"] = self._generate_gcp_terraform(gcp_findings, res_map)
            bundle["gcp_org_policies.yaml"] = self._generate_gcp_org_policies()

        return bundle

    def _generate_aws_terraform(
        self, findings: list[CloudFinding], res_map: dict[str, CloudResource]
    ) -> str:
        blocks = [
            "# -----------------------------------------------------------------------------",
            "# NetSpecter Automated AWS Security Remediation Module",
            "# Generated automatically to enforce CIS Benchmarks and eliminate IAM PrivEsc",
            "# -----------------------------------------------------------------------------",
            'terraform {\n  required_version = ">= 1.5.0"\n  required_providers {\n    aws = {\n      source  = "hashicorp/aws"\n      version = "~> 5.0"\n    }\n  }\n}\n',
        ]

        seen_buckets: set[str] = set()
        seen_ec2: set[str] = set()

        for f in findings:
            target = f.target_asset.split("/")[-1].split(":")[-1]

            # S3 remediations
            if "S3" in f.id and target not in seen_buckets:
                seen_buckets.add(target)
                safe_name = target.replace("-", "_").replace(".", "_")
                blocks.append(
                    f"# Remediation for S3 Bucket: {target}\n"
                    f'resource "aws_s3_bucket_public_access_block" "{safe_name}_bpa" {{\n'
                    f'  bucket = "{target}"\n'
                    f"  block_public_acls       = true\n"
                    f"  block_public_policy     = true\n"
                    f"  ignore_public_acls      = true\n"
                    f"  restrict_public_buckets = true\n"
                    f"}}\n\n"
                    f'resource "aws_s3_bucket_server_side_encryption_configuration" "{safe_name}_sse" {{\n'
                    f'  bucket = "{target}"\n'
                    f"  rule {{\n"
                    f"    apply_server_side_encryption_by_default {{\n"
                    f'      sse_algorithm = "aws:kms"\n'
                    f"    }}\n"
                    f"  }}\n"
                    f"}}\n\n"
                    f'resource "aws_s3_bucket_policy" "{safe_name}_enforce_tls" {{\n'
                    f'  bucket = "{target}"\n'
                    f"  policy = jsonencode({{\n"
                    f'    Version = "2012-10-17"\n'
                    f"    Statement = [\n"
                    f"      {{\n"
                    f'        Sid       = "DenyInsecureTransport"\n'
                    f'        Effect    = "Deny"\n'
                    f'        Principal = "*"\n'
                    f'        Action    = "s3:*"\n'
                    f"        Resource  = [\n"
                    f'          "arn:aws:s3:::{target}",\n'
                    f'          "arn:aws:s3:::{target}/*"\n'
                    f"        ]\n"
                    f"        Condition = {{\n"
                    f"          Bool = {{\n"
                    f'            "aws:SecureTransport" = "false"\n'
                    f"          }}\n"
                    f"        }}\n"
                    f"      }}\n"
                    f"    ]\n"
                    f"  }})\n"
                    f"}}\n"
                )

            # EC2 remediations
            elif "EC2" in f.id and target not in seen_ec2:
                seen_ec2.add(target)
                safe_name = target.replace("-", "_")
                blocks.append(
                    f"# Hardened Launch Template Enforcing IMDSv2 & Encrypted EBS: {target}\n"
                    f'resource "aws_launch_template" "{safe_name}_hardened" {{\n'
                    f'  name = "{target}-hardened-template"\n\n'
                    f"  metadata_options {{\n"
                    f'    http_endpoint               = "enabled"\n'
                    f'    http_tokens                 = "required"\n'
                    f"    http_put_response_hop_limit = 1\n"
                    f'    instance_metadata_tags      = "enabled"\n'
                    f"  }}\n\n"
                    f"  block_device_mappings {{\n"
                    f'    device_name = "/dev/xvda"\n'
                    f"    ebs {{\n"
                    f"      encrypted   = true\n"
                    f"      volume_size = 30\n"
                    f'      volume_type = "gp3"\n'
                    f"    }}\n"
                    f"  }}\n"
                    f"}}\n"
                )

        return "\n".join(blocks)

    def _generate_aws_scp(self) -> str:
        """Synthesize AWS Service Control Policy (SCP) preventing privilege escalation."""
        return """{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "EnforceIMDSv2AcrossOrganization",
      "Effect": "Deny",
      "Action": "ec2:RunInstances",
      "Resource": "arn:aws:ec2:*:*:instance/*",
      "Condition": {
        "StringNotEquals": {
          "ec2:MetadataHttpTokens": "required"
        }
      }
    },
    {
      "Sid": "ProhibitIAMUnauthorizedPrivEscActions",
      "Effect": "Deny",
      "Action": [
        "iam:CreatePolicyVersion",
        "iam:SetDefaultPolicyVersion",
        "iam:PutUserPolicy",
        "iam:PutRolePolicy",
        "iam:AttachUserPolicy",
        "iam:AttachRolePolicy"
      ],
      "Resource": "*",
      "Condition": {
        "ArnNotLike": {
          "aws:PrincipalArn": [
            "arn:aws:iam::*:role/aws-service-role/*",
            "arn:aws:iam::*:role/SecurityAdminPipelineRole"
          ]
        }
      }
    },
    {
      "Sid": "ProtectCloudTrailAuditTrails",
      "Effect": "Deny",
      "Action": [
        "cloudtrail:DeleteTrail",
        "cloudtrail:StopLogging",
        "cloudtrail:UpdateTrail"
      ],
      "Resource": "*"
    }
  ]
}"""

    def _generate_azure_terraform(
        self, findings: list[CloudFinding], res_map: dict[str, CloudResource]
    ) -> str:
        blocks = [
            "# -----------------------------------------------------------------------------",
            "# NetSpecter Automated Azure Security Remediation Module",
            "# -----------------------------------------------------------------------------",
            'terraform {\n  required_version = ">= 1.5.0"\n  required_providers {\n    azurerm = {\n      source  = "hashicorp/azurerm"\n      version = "~> 3.0"\n    }\n  }\n}\n',
        ]

        seen_storage: set[str] = set()
        seen_kv: set[str] = set()

        for f in findings:
            target = f.target_asset.split("/")[-1]
            if "STORAGE" in f.id and target not in seen_storage:
                seen_storage.add(target)
                safe_name = target.replace("-", "_")
                blocks.append(
                    f"# Remediation for Azure Storage Account: {target}\n"
                    f"# Apply to azurerm_storage_account.{safe_name}\n"
                    f'# min_tls_version                 = "TLS1_2"\n'
                    f"# allow_nested_items_to_be_public = false\n"
                    f"# enable_https_traffic_only       = true\n"
                )

            elif "KV" in f.id and target not in seen_kv:
                seen_kv.add(target)
                safe_name = target.replace("-", "_")
                blocks.append(
                    f"# Remediation for Azure Key Vault: {target}\n"
                    f"# purge_protection_enabled        = true\n"
                    f"# public_network_access_enabled   = false\n"
                    f"# soft_delete_retention_days      = 90\n"
                )

        return "\n".join(blocks)

    def _generate_gcp_terraform(
        self, findings: list[CloudFinding], res_map: dict[str, CloudResource]
    ) -> str:
        blocks = [
            "# -----------------------------------------------------------------------------",
            "# NetSpecter Automated Google Cloud Platform (GCP) Security Remediation Module",
            "# -----------------------------------------------------------------------------",
            'terraform {\n  required_version = ">= 1.5.0"\n  required_providers {\n    google = {\n      source  = "hashicorp/google"\n      version = "~> 5.0"\n    }\n  }\n}\n',
        ]

        seen_gcs: set[str] = set()
        for f in findings:
            target = f.target_asset.split("/")[-1]
            if "GCS" in f.id and target not in seen_gcs:
                seen_gcs.add(target)
                safe_name = target.replace("-", "_")
                blocks.append(
                    f"# Hardened GCS Bucket: {target}\n"
                    f'resource "google_storage_bucket" "{safe_name}_hardened" {{\n'
                    f'  name                        = "{target}"\n'
                    f'  location                    = "US"\n'
                    f"  uniform_bucket_level_access = true\n"
                    f'  public_access_prevention    = "enforced"\n\n'
                    f"  versioning {{\n"
                    f"    enabled = true\n"
                    f"  }}\n"
                    f"}}\n"
                )

        return "\n".join(blocks)

    def _generate_gcp_org_policies(self) -> str:
        """Synthesize GCP Organization Policies enforcing foundational guardrails."""
        return """# -----------------------------------------------------------------------------
# NetSpecter GCP Organization Policy Guardrails
# -----------------------------------------------------------------------------
# 1. Enforce Uniform Bucket-Level Access across all projects
name: organizations/ORG_ID/policies/storage.uniformBucketLevelAccess
spec:
  rules:
    - enforce: true

# 2. Block Service Account Key Creation
name: organizations/ORG_ID/policies/iam.disableServiceAccountKeyCreation
spec:
  rules:
    - enforce: true

# 3. Disable Serial Console Access
name: organizations/ORG_ID/policies/compute.disableSerialPortAccess
spec:
  rules:
    - enforce: true
"""
