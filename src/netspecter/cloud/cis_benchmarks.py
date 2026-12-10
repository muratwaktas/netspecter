"""
NetSpecter CIS Cloud Foundations Benchmark Evaluator.
Implements CIS AWS Foundations Benchmark v3.0, CIS Microsoft Azure Foundations Benchmark v2.1,
and CIS Google Cloud Platform Foundation Benchmark v3.0.
"""

from __future__ import annotations

import logging
from typing import Any

from netspecter.cloud.cspm_models import (
    CISBenchmarkItem,
    CISBenchmarkStatus,
    CISComplianceReport,
    CloudResource,
    CloudResourceType,
    IAMPrincipal,
)
from netspecter.core.models import RiskSeverity

logger = logging.getLogger("netspecter.cloud.cis_benchmarks")


class CISBenchmarkEvaluator:
    """Evaluates cloud configurations against Center for Internet Security (CIS) benchmarks."""

    def evaluate_aws(
        self,
        resources: list[CloudResource],
        principals: list[IAMPrincipal],
        account_metadata: dict[str, Any] | None = None,
    ) -> CISComplianceReport:
        """Evaluate configuration against CIS AWS Foundations Benchmark v3.0."""
        meta = account_metadata or {}
        items: list[CISBenchmarkItem] = []

        # 1.1 MFA on Root Account
        root_mfa = meta.get("root_mfa_enabled", True)
        items.append(
            CISBenchmarkItem(
                id="CIS-AWS-1.1",
                benchmark_name="CIS AWS Foundations v3.0",
                section="1. Identity and Access Management",
                title="Ensure MFA is enabled for the 'root' user account",
                status=CISBenchmarkStatus.PASS if root_mfa else CISBenchmarkStatus.FAIL,
                severity=RiskSeverity.CRITICAL,
                scored=True,
                description="The root user account has full unrestricted access to all AWS resources.",
                rationale="Compromise of the root account results in complete environment loss without recourse.",
                audit_procedure="aws iam get-account-summary | jq .SummaryMap.AccountMFAEnabled",
                remediation_procedure="Log in as the root user and configure hardware or virtual MFA device.",
            )
        )

        # 1.16 IAM policies attached only to groups or roles
        direct_user_policies = any(
            p.principal_type.value == "user" and (p.attached_policies or p.statements)
            for p in principals
        )
        items.append(
            CISBenchmarkItem(
                id="CIS-AWS-1.16",
                benchmark_name="CIS AWS Foundations v3.0",
                section="1. Identity and Access Management",
                title="Ensure IAM policies are attached only to groups or roles (not directly to users)",
                status=CISBenchmarkStatus.FAIL if direct_user_policies else CISBenchmarkStatus.PASS,
                severity=RiskSeverity.MEDIUM,
                scored=True,
                description="Policies should be centrally assigned to IAM groups or roles to maintain visibility.",
                rationale="Direct assignment leads to permission sprawl, orphan privileges, and auditing blindspots.",
                audit_procedure="aws iam list-users and aws iam list-attached-user-policies",
                remediation_procedure="Detach policies from individual users and assign through IAM Groups.",
            )
        )

        # 2.1.1 S3 Bucket SecureTransport
        s3_buckets = [r for r in resources if r.resource_type == CloudResourceType.S3_BUCKET]
        s3_insecure_transport = any(
            not b.tls_enforced or b.configuration.get("enforce_ssl") is False for b in s3_buckets
        )
        items.append(
            CISBenchmarkItem(
                id="CIS-AWS-2.1.1",
                benchmark_name="CIS AWS Foundations v3.0",
                section="2. Storage",
                title="Ensure S3 Bucket Policy allows only encrypted requests (aws:SecureTransport)",
                status=CISBenchmarkStatus.FAIL
                if s3_insecure_transport
                else CISBenchmarkStatus.PASS,
                severity=RiskSeverity.HIGH,
                scored=True,
                description="S3 buckets should mandate HTTPS using a deny condition for aws:SecureTransport == false.",
                rationale="Unencrypted HTTP requests expose credentials and data to man-in-the-middle interception.",
                audit_procedure="Inspect S3 bucket policy statements for Deny with aws:SecureTransport=false.",
                remediation_procedure="Add bucket policy statement denying s3:* when aws:SecureTransport is false.",
            )
        )

        # 2.1.2 S3 Block Public Access
        s3_public = any(
            b.public_access
            or not b.configuration.get("block_public_access", {}).get("block_public_acls", True)
            for b in s3_buckets
        )
        items.append(
            CISBenchmarkItem(
                id="CIS-AWS-2.1.2",
                benchmark_name="CIS AWS Foundations v3.0",
                section="2. Storage",
                title="Ensure S3 Buckets have Block Public Access settings enabled",
                status=CISBenchmarkStatus.FAIL if s3_public else CISBenchmarkStatus.PASS,
                severity=RiskSeverity.CRITICAL,
                scored=True,
                description="S3 Block Public Access prevents inadvertent public exposure of bucket data.",
                rationale="Public bucket exposures remain a primary vector for large-scale data breaches.",
                audit_procedure="aws s3api get-public-access-block --bucket <bucket_name>",
                remediation_procedure="Enable all 4 S3 Block Public Access settings on the bucket or account.",
            )
        )

        # 4.1 Security Groups Ingress on Port 22
        ec2_instances = [r for r in resources if r.resource_type == CloudResourceType.EC2_INSTANCE]
        open_ssh = False
        for ec2 in ec2_instances:
            for rule in ec2.configuration.get("security_group_ingress", []):
                if rule.get("cidr") in ("0.0.0.0/0", "::/0") and rule.get("port") in (
                    22,
                    "*",
                    None,
                ):
                    open_ssh = True
                    break

        items.append(
            CISBenchmarkItem(
                id="CIS-AWS-4.1",
                benchmark_name="CIS AWS Foundations v3.0",
                section="4. Networking",
                title="Ensure no security groups allow ingress from 0.0.0.0/0 to port 22 (SSH)",
                status=CISBenchmarkStatus.FAIL if open_ssh else CISBenchmarkStatus.PASS,
                severity=RiskSeverity.CRITICAL,
                scored=True,
                description="Security groups should not permit unrestricted SSH access from anywhere on the Internet.",
                rationale="Open SSH ports are perpetually targeted by brute-force bots and vulnerability scanners.",
                audit_procedure="aws ec2 describe-security-groups --filters Name=ip-permission.from-port,Values=22",
                remediation_procedure="Remove 0.0.0.0/0 rule; use bastion host or AWS SSM Session Manager.",
            )
        )

        # 5.1 IMDSv2 Required on EC2 Instances
        imds_v1_found = any(
            not ec2.imds_v2_required
            or ec2.configuration.get("metadata_options", {}).get("http_tokens") != "required"
            for ec2 in ec2_instances
        )
        items.append(
            CISBenchmarkItem(
                id="CIS-AWS-5.1",
                benchmark_name="CIS AWS Foundations v3.0",
                section="5. Compute",
                title="Ensure Instance Metadata Service Version 2 (IMDSv2) is required on EC2",
                status=CISBenchmarkStatus.FAIL if imds_v1_found else CISBenchmarkStatus.PASS,
                severity=RiskSeverity.HIGH,
                scored=True,
                description="IMDSv2 provides session-oriented authentication to mitigate SSRF credential theft.",
                rationale="IMDSv1 allows unauthenticated GET requests, easily exploitable via web SSRF bugs.",
                audit_procedure="aws ec2 describe-instances --query 'Reservations[*].Instances[*].MetadataOptions'",
                remediation_procedure="aws ec2 modify-instance-metadata-options --instance-id <id> --http-tokens required",
            )
        )

        report = CISComplianceReport(
            benchmark_name="CIS AWS Foundations Benchmark",
            version="v3.0.0",
            items=items,
        )
        report.calculate_score()
        return report

    def evaluate_azure(
        self,
        resources: list[CloudResource],
        account_metadata: dict[str, Any] | None = None,
    ) -> CISComplianceReport:
        """Evaluate configuration against CIS Microsoft Azure Foundations Benchmark v2.1."""
        items: list[CISBenchmarkItem] = []

        # 2.1.1 Secure transfer required
        storage_accts = [
            r for r in resources if r.resource_type == CloudResourceType.AZURE_STORAGE_CONTAINER
        ]
        insecure_https = any(
            s.configuration.get("supports_https_traffic_only", True) is False for s in storage_accts
        )
        items.append(
            CISBenchmarkItem(
                id="CIS-AZURE-2.1.1",
                benchmark_name="CIS Microsoft Azure Foundations v2.1",
                section="2. Storage Accounts",
                title="Ensure 'Secure transfer required' is set to 'Enabled' for storage accounts",
                status=CISBenchmarkStatus.FAIL if insecure_https else CISBenchmarkStatus.PASS,
                severity=RiskSeverity.HIGH,
                scored=True,
                description="Mandates HTTPS for all REST API transactions against Azure Storage.",
                rationale="Unencrypted communication exposes data in transit to wiretapping and replay attacks.",
                audit_procedure="az storage account show --query enableHttpsTrafficOnly",
                remediation_procedure="az storage account update --name <acct> --https-only true",
            )
        )

        # 2.1.2 Allow Blob public access disabled
        public_blob_allowed = any(
            s.configuration.get("allow_blob_public_access", False) or s.public_access
            for s in storage_accts
        )
        items.append(
            CISBenchmarkItem(
                id="CIS-AZURE-2.1.2",
                benchmark_name="CIS Microsoft Azure Foundations v2.1",
                section="2. Storage Accounts",
                title="Ensure 'Allow Blob public access' is set to 'Disabled'",
                status=CISBenchmarkStatus.FAIL if public_blob_allowed else CISBenchmarkStatus.PASS,
                severity=RiskSeverity.CRITICAL,
                scored=True,
                description="Disables anonymous public read access to all containers and blobs in storage accounts.",
                rationale="Prevents accidental disclosure of proprietary blobs and database backups.",
                audit_procedure="az storage account show --query allowBlobPublicAccess",
                remediation_procedure="az storage account update --name <acct> --allow-blob-public-access false",
            )
        )

        # 2.1.3 Minimum TLS version 1.2
        weak_tls = any(
            s.configuration.get("minimum_tls_version", "TLS1_2") != "TLS1_2" for s in storage_accts
        )
        items.append(
            CISBenchmarkItem(
                id="CIS-AZURE-2.1.3",
                benchmark_name="CIS Microsoft Azure Foundations v2.1",
                section="2. Storage Accounts",
                title="Ensure 'Minimum TLS version' is set to 'Version 1.2'",
                status=CISBenchmarkStatus.FAIL if weak_tls else CISBenchmarkStatus.PASS,
                severity=RiskSeverity.HIGH,
                scored=True,
                description="Enforces TLS 1.2 minimum for incoming client connections.",
                rationale="TLS 1.0 and 1.1 possess known cryptanalytic weaknesses (POODLE, BEAST).",
                audit_procedure="az storage account show --query minimumTlsVersion",
                remediation_procedure="az storage account update --name <acct> --min-tls-version TLS1_2",
            )
        )

        # 4.1 Key Vault Purge Protection
        keyvaults = [r for r in resources if r.resource_type == CloudResourceType.AZURE_KEY_VAULT]
        purge_disabled = any(
            k.configuration.get("purge_protection_enabled", True) is False for k in keyvaults
        )
        items.append(
            CISBenchmarkItem(
                id="CIS-AZURE-4.1",
                benchmark_name="CIS Microsoft Azure Foundations v2.1",
                section="4. Security & Key Vault",
                title="Ensure Key Vault purge protection is enabled",
                status=CISBenchmarkStatus.FAIL if purge_disabled else CISBenchmarkStatus.PASS,
                severity=RiskSeverity.HIGH,
                scored=True,
                description="Purge protection enforces a mandatory retention period for deleted vaults and secrets.",
                rationale="Prevents permanent, unrecoverable deletion of cryptographic keys during extortion incidents.",
                audit_procedure="az keyvault show --query properties.enablePurgeProtection",
                remediation_procedure="az keyvault update --name <kv> --enable-purge-protection true",
            )
        )

        report = CISComplianceReport(
            benchmark_name="CIS Microsoft Azure Foundations Benchmark",
            version="v2.1.0",
            items=items,
        )
        report.calculate_score()
        return report

    def evaluate_gcp(
        self,
        resources: list[CloudResource],
        account_metadata: dict[str, Any] | None = None,
    ) -> CISComplianceReport:
        """Evaluate configuration against CIS Google Cloud Platform Foundation Benchmark v3.0."""
        items: list[CISBenchmarkItem] = []

        # 2.1 Uniform Bucket-Level Access
        gcs_buckets = [r for r in resources if r.resource_type == CloudResourceType.GCS_BUCKET]
        ubla_disabled = any(
            g.configuration.get("uniform_bucket_level_access", True) is False for g in gcs_buckets
        )
        items.append(
            CISBenchmarkItem(
                id="CIS-GCP-2.1",
                benchmark_name="CIS Google Cloud Platform Foundation v3.0",
                section="2. Storage",
                title="Ensure Cloud Storage buckets have uniform bucket-level access enabled",
                status=CISBenchmarkStatus.FAIL if ubla_disabled else CISBenchmarkStatus.PASS,
                severity=RiskSeverity.HIGH,
                scored=True,
                description="Uniform bucket-level access unifies access control exclusively to Cloud IAM.",
                rationale="Individual object ACLs can unintentionally grant anonymous read access to specific files.",
                audit_procedure="gcloud storage buckets describe gs://<bucket> --format='json(uniformBucketLevelAccess)'",
                remediation_procedure="gcloud storage buckets update gs://<bucket> --uniform-bucket-level-access",
            )
        )

        # 3.1 OS Login Enabled
        gce_vms = [
            r for r in resources if r.resource_type == CloudResourceType.GCP_COMPUTE_INSTANCE
        ]
        os_login_disabled = any(
            gce.configuration.get("metadata", {}).get("enable-oslogin", "false").upper() != "TRUE"
            for gce in gce_vms
        )
        items.append(
            CISBenchmarkItem(
                id="CIS-GCP-3.1",
                benchmark_name="CIS Google Cloud Platform Foundation v3.0",
                section="3. Compute Engine",
                title="Ensure OS Login is enabled for Compute Engine instances",
                status=CISBenchmarkStatus.FAIL if os_login_disabled else CISBenchmarkStatus.PASS,
                severity=RiskSeverity.HIGH,
                scored=True,
                description="OS Login ties Linux user accounts directly to Google Workspace / Cloud IAM credentials.",
                rationale="Prevents SSH key sprawl and backdoor accounts created via instance metadata.",
                audit_procedure="gcloud compute project-info describe --format='value(commonInstanceMetadata.items)'",
                remediation_procedure="gcloud compute project-info add-metadata --metadata enable-oslogin=TRUE",
            )
        )

        # 4.1 Cloud SQL Require SSL
        sql_instances = [r for r in resources if r.resource_type == CloudResourceType.GCP_CLOUD_SQL]
        sql_no_ssl = any(
            sql.configuration.get("ip_configuration", {}).get("require_ssl", True) is False
            for sql in sql_instances
        )
        items.append(
            CISBenchmarkItem(
                id="CIS-GCP-4.1",
                benchmark_name="CIS Google Cloud Platform Foundation v3.0",
                section="4. Cloud SQL",
                title="Ensure Cloud SQL database instances require incoming connections to use SSL",
                status=CISBenchmarkStatus.FAIL if sql_no_ssl else CISBenchmarkStatus.PASS,
                severity=RiskSeverity.HIGH,
                scored=True,
                description="Mandates TLS encryption for all client connections to Cloud SQL instances.",
                rationale="Cleartext network connections allow sniffing of queries and credentials.",
                audit_procedure="gcloud sql instances describe <instance> --format='value(settings.ipConfiguration.requireSsl)'",
                remediation_procedure="gcloud sql instances patch <instance> --require-ssl",
            )
        )

        report = CISComplianceReport(
            benchmark_name="CIS Google Cloud Platform Foundation Benchmark",
            version="v3.0.0",
            items=items,
        )
        report.calculate_score()
        return report
