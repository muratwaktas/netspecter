"""
NetSpecter Multi-Cloud Security Posture Management (CSPM) Auditor.
Evaluates configuration compliance and security misconfigurations across Amazon Web Services (AWS),
Microsoft Azure, and Google Cloud Platform (GCP).
"""

from __future__ import annotations

import logging

from netspecter.cloud.cspm_models import CloudResource, CloudResourceType
from netspecter.cloud.models import CloudFinding, CloudFindingType, CloudProvider
from netspecter.core.models import RiskSeverity

logger = logging.getLogger("netspecter.cloud.cspm_auditor")


class CSPMAuditor:
    """Multi-cloud security posture evaluation and misconfiguration detection engine."""

    def audit_resource(self, resource: CloudResource) -> list[CloudFinding]:
        """
        Evaluate a single cloud resource against posture security rules.

        Args:
            resource: CloudResource entity with provider, configuration, and metadata.

        Returns:
            List of identified CloudFindings for misconfigurations.
        """
        findings: list[CloudFinding] = []

        if resource.provider == CloudProvider.AWS:
            findings.extend(self._audit_aws_resource(resource))
        elif resource.provider == CloudProvider.AZURE:
            findings.extend(self._audit_azure_resource(resource))
        elif resource.provider == CloudProvider.GCP:
            findings.extend(self._audit_gcp_resource(resource))

        return findings

    def audit_resources(self, resources: list[CloudResource]) -> list[CloudFinding]:
        """Audit batch of multi-cloud resources."""
        all_findings: list[CloudFinding] = []
        for res in resources:
            all_findings.extend(self.audit_resource(res))
        return all_findings

    # -------------------------------------------------------------------------
    # AWS Rules
    # -------------------------------------------------------------------------

    def _audit_aws_resource(self, res: CloudResource) -> list[CloudFinding]:
        findings: list[CloudFinding] = []
        cfg = res.configuration

        # 1. AWS S3 Buckets
        if res.resource_type == CloudResourceType.S3_BUCKET:
            # Block Public Access
            bpa = cfg.get("block_public_access", {})
            is_bpa_disabled = (
                not bpa.get("block_public_acls", True)
                or not bpa.get("block_public_policy", True)
                or not bpa.get("ignore_public_acls", True)
                or not bpa.get("restrict_public_buckets", True)
            )
            if res.public_access or is_bpa_disabled:
                findings.append(
                    CloudFinding(
                        id=f"CSPM-AWS-S3-PUB-{res.name}",
                        finding_type=CloudFindingType.PUBLIC_STORAGE_BUCKET,
                        provider=CloudProvider.AWS,
                        title=f"S3 Bucket '{res.name}' Public Access Block Disabled",
                        severity=RiskSeverity.CRITICAL,
                        target_asset=res.arn_or_uri,
                        description=(
                            f"AWS S3 bucket '{res.name}' has Block Public Access settings disabled or allows "
                            "anonymous public reads/writes, exposing internal objects to the public Internet."
                        ),
                        evidence=f"PublicAccess={res.public_access}, BlockPublicAccessSettings={bpa}",
                        remediation=(
                            "Enable S3 Block Public Access at the bucket and account level: "
                            "Set BlockPublicAcls, BlockPublicPolicy, IgnorePublicAcls, and RestrictPublicBuckets to true."
                        ),
                        cwe_id="CWE-200",
                    )
                )

            # Server-Side Encryption (KMS / AES-256)
            if not res.encrypted or not cfg.get("server_side_encryption"):
                findings.append(
                    CloudFinding(
                        id=f"CSPM-AWS-S3-ENC-{res.name}",
                        finding_type=CloudFindingType.PUBLIC_STORAGE_BUCKET,
                        provider=CloudProvider.AWS,
                        title=f"S3 Bucket '{res.name}' Lacks Default Server-Side Encryption",
                        severity=RiskSeverity.HIGH,
                        target_asset=res.arn_or_uri,
                        description=f"S3 bucket '{res.name}' does not enforce AWS KMS or AES-256 default encryption at rest.",
                        evidence=f"Encrypted={res.encrypted}, SSE={cfg.get('server_side_encryption')}",
                        remediation="Configure default encryption with aws:kms or AES256 via aws_s3_bucket_server_side_encryption_configuration.",
                        cwe_id="CWE-311",
                    )
                )

            # Insecure Transport (TLS enforcement)
            if not res.tls_enforced or cfg.get("enforce_ssl") is False:
                findings.append(
                    CloudFinding(
                        id=f"CSPM-AWS-S3-TLS-{res.name}",
                        finding_type=CloudFindingType.PUBLIC_STORAGE_BUCKET,
                        provider=CloudProvider.AWS,
                        title=f"S3 Bucket '{res.name}' Allows Unencrypted HTTP Requests",
                        severity=RiskSeverity.MEDIUM,
                        target_asset=res.arn_or_uri,
                        description=f"Bucket policy on '{res.name}' does not explicitly deny requests where aws:SecureTransport is false.",
                        evidence="Missing Deny statement with Condition aws:SecureTransport=false.",
                        remediation="Add bucket policy statement denying s3:* when aws:SecureTransport condition is false.",
                        cwe_id="CWE-319",
                    )
                )

            # Bucket Versioning & MFA Delete
            if not cfg.get("versioning_enabled", True):
                findings.append(
                    CloudFinding(
                        id=f"CSPM-AWS-S3-VER-{res.name}",
                        finding_type=CloudFindingType.PUBLIC_STORAGE_BUCKET,
                        provider=CloudProvider.AWS,
                        title=f"S3 Bucket '{res.name}' Versioning Disabled (Ransomware Risk)",
                        severity=RiskSeverity.LOW,
                        target_asset=res.arn_or_uri,
                        description=f"Object versioning is disabled on '{res.name}'. Deleted or modified objects cannot be restored.",
                        evidence="versioning_enabled=False",
                        remediation="Enable S3 bucket versioning and configure MFA Delete for production repositories.",
                        cwe_id="CWE-16",
                    )
                )

        # 2. AWS EC2 Instances
        elif res.resource_type == CloudResourceType.EC2_INSTANCE:
            # IMDSv2 Enforcement
            imds = cfg.get("metadata_options", {})
            http_tokens = imds.get("http_tokens", "optional")
            hop_limit = imds.get("http_put_response_hop_limit", 2)
            if not res.imds_v2_required or http_tokens != "required" or hop_limit > 1:
                findings.append(
                    CloudFinding(
                        id=f"CSPM-AWS-EC2-IMDS-{res.name}",
                        finding_type=CloudFindingType.IMDS_METADATA_EXPOSURE,
                        provider=CloudProvider.AWS,
                        title=f"EC2 Instance '{res.name}' Permits Insecure IMDSv1 (SSRF Vulnerable)",
                        severity=RiskSeverity.HIGH,
                        target_asset=res.arn_or_uri,
                        description=(
                            f"EC2 instance '{res.name}' allows IMDSv1 tokenless metadata queries "
                            f"(http_tokens='{http_tokens}', hop_limit={hop_limit}). "
                            "Web application SSRF can instantly compromise instance profile IAM credentials."
                        ),
                        evidence=f"HttpTokens={http_tokens}, HopLimit={hop_limit}",
                        remediation="Enforce IMDSv2: Set http_tokens = 'required' and http_put_response_hop_limit = 1.",
                        cwe_id="CWE-918",
                    )
                )

            # Security Groups Open Ingress
            sg_rules = cfg.get("security_group_ingress", [])
            for rule in sg_rules:
                cidr = rule.get("cidr", "")
                port = rule.get("port")
                if cidr in ("0.0.0.0/0", "::/0"):
                    if port in (22, 3389, "*", "all", None):
                        findings.append(
                            CloudFinding(
                                id=f"CSPM-AWS-EC2-SG-{res.name}-{port}",
                                finding_type=CloudFindingType.EXPOSED_CONTAINER_API,
                                provider=CloudProvider.AWS,
                                title=f"EC2 Security Group Open to Internet on Port {port} ({res.name})",
                                severity=RiskSeverity.CRITICAL
                                if port in (22, 3389)
                                else RiskSeverity.HIGH,
                                target_asset=res.arn_or_uri,
                                description=(
                                    f"Security group for instance '{res.name}' permits unrestricted inbound traffic "
                                    f"from 0.0.0.0/0 on sensitive administrative port {port}."
                                ),
                                evidence=f"Ingress rule: cidr={cidr}, port={port}",
                                remediation="Restrict security group ingress to authorized corporate CIDR blocks or AWS Systems Manager (SSM).",
                                cwe_id="CWE-284",
                            )
                        )

            # Unencrypted EBS Volume
            if not res.encrypted or cfg.get("ebs_encrypted") is False:
                findings.append(
                    CloudFinding(
                        id=f"CSPM-AWS-EC2-EBS-{res.name}",
                        finding_type=CloudFindingType.EXPOSED_DEVOPS_CONTROL_PLANE,
                        provider=CloudProvider.AWS,
                        title=f"EC2 Instance '{res.name}' Has Unencrypted EBS Volume",
                        severity=RiskSeverity.MEDIUM,
                        target_asset=res.arn_or_uri,
                        description=f"Attached EBS storage volume for '{res.name}' is unencrypted at rest.",
                        evidence="ebs_encrypted=False",
                        remediation="Enable default EBS encryption with KMS customer-managed key (CMK).",
                        cwe_id="CWE-311",
                    )
                )

        # 3. AWS RDS Instances
        elif res.resource_type == CloudResourceType.RDS_INSTANCE:
            if cfg.get("publicly_accessible", False):
                findings.append(
                    CloudFinding(
                        id=f"CSPM-AWS-RDS-PUB-{res.name}",
                        finding_type=CloudFindingType.EXPOSED_DEVOPS_CONTROL_PLANE,
                        provider=CloudProvider.AWS,
                        title=f"RDS Database '{res.name}' Is Publicly Accessible to the Internet",
                        severity=RiskSeverity.CRITICAL,
                        target_asset=res.arn_or_uri,
                        description=(
                            f"Database '{res.name}' has 'publicly_accessible=True'. It is assigned a public IP "
                            "and accessible directly from outside the VPC."
                        ),
                        evidence="publicly_accessible=True",
                        remediation="Set PubliclyAccessible to false and position database in private database subnets.",
                        cwe_id="CWE-668",
                    )
                )

            if not cfg.get("storage_encrypted", True):
                findings.append(
                    CloudFinding(
                        id=f"CSPM-AWS-RDS-ENC-{res.name}",
                        finding_type=CloudFindingType.EXPOSED_DEVOPS_CONTROL_PLANE,
                        provider=CloudProvider.AWS,
                        title=f"RDS Database '{res.name}' Storage Is Not Encrypted",
                        severity=RiskSeverity.HIGH,
                        target_asset=res.arn_or_uri,
                        description=f"RDS instance '{res.name}' does not utilize AWS KMS storage encryption.",
                        evidence="storage_encrypted=False",
                        remediation="Create snapshot, copy with encryption enabled, and restore encrypted database instance.",
                        cwe_id="CWE-311",
                    )
                )

        # 4. AWS CloudTrail
        elif res.resource_type == CloudResourceType.CLOUDTRAIL:
            if not cfg.get("is_multi_region_trail", True):
                findings.append(
                    CloudFinding(
                        id=f"CSPM-AWS-TRAIL-MR-{res.name}",
                        finding_type=CloudFindingType.EXPOSED_DEVOPS_CONTROL_PLANE,
                        provider=CloudProvider.AWS,
                        title=f"CloudTrail '{res.name}' Not Configured for Multi-Region Collection",
                        severity=RiskSeverity.HIGH,
                        target_asset=res.arn_or_uri,
                        description="Trail does not collect management events across all AWS regions, blinding SOC to activity in unused regions.",
                        evidence="is_multi_region_trail=False",
                        remediation="Enable Multi-Region Trail to log API activity across all AWS regions.",
                        cwe_id="CWE-778",
                    )
                )

            if not cfg.get("log_file_validation_enabled", True):
                findings.append(
                    CloudFinding(
                        id=f"CSPM-AWS-TRAIL-VAL-{res.name}",
                        finding_type=CloudFindingType.EXPOSED_DEVOPS_CONTROL_PLANE,
                        provider=CloudProvider.AWS,
                        title=f"CloudTrail '{res.name}' Log File Validation Disabled",
                        severity=RiskSeverity.MEDIUM,
                        target_asset=res.arn_or_uri,
                        description="Log file integrity validation is disabled. Attackers can tamper with or delete audit logs undetected.",
                        evidence="log_file_validation_enabled=False",
                        remediation="Enable log file validation with cryptographic digests: EnableLogFileValidation=true.",
                        cwe_id="CWE-353",
                    )
                )

        return findings

    # -------------------------------------------------------------------------
    # Azure Rules
    # -------------------------------------------------------------------------

    def _audit_azure_resource(self, res: CloudResource) -> list[CloudFinding]:
        findings: list[CloudFinding] = []
        cfg = res.configuration

        # 1. Azure Storage Containers & Accounts
        if res.resource_type == CloudResourceType.AZURE_STORAGE_CONTAINER:
            if cfg.get("allow_blob_public_access", False) or res.public_access:
                findings.append(
                    CloudFinding(
                        id=f"CSPM-AZ-STORAGE-PUB-{res.name}",
                        finding_type=CloudFindingType.PUBLIC_STORAGE_BUCKET,
                        provider=CloudProvider.AZURE,
                        title=f"Azure Storage Account '{res.name}' Permits Public Blob Access",
                        severity=RiskSeverity.CRITICAL,
                        target_asset=res.arn_or_uri,
                        description=f"Storage account '{res.name}' has 'allow_blob_public_access=True', allowing anonymous reads of container data.",
                        evidence="allow_blob_public_access=True",
                        remediation="Set allow_blob_public_access = false on the Azure Storage Account.",
                        cwe_id="CWE-200",
                    )
                )

            min_tls = cfg.get("minimum_tls_version", "TLS1_2")
            if min_tls != "TLS1_2":
                findings.append(
                    CloudFinding(
                        id=f"CSPM-AZ-STORAGE-TLS-{res.name}",
                        finding_type=CloudFindingType.PUBLIC_STORAGE_BUCKET,
                        provider=CloudProvider.AZURE,
                        title=f"Azure Storage '{res.name}' Permits Deprecated TLS Version ({min_tls})",
                        severity=RiskSeverity.HIGH,
                        target_asset=res.arn_or_uri,
                        description=f"Storage account allows deprecated TLS 1.0 or 1.1 connections (configured: {min_tls}).",
                        evidence=f"minimum_tls_version={min_tls}",
                        remediation="Configure min_tls_version = 'TLS1_2' to reject obsolete cryptographic ciphers.",
                        cwe_id="CWE-326",
                    )
                )

            if cfg.get("supports_https_traffic_only", True) is False:
                findings.append(
                    CloudFinding(
                        id=f"CSPM-AZ-STORAGE-HTTPS-{res.name}",
                        finding_type=CloudFindingType.PUBLIC_STORAGE_BUCKET,
                        provider=CloudProvider.AZURE,
                        title=f"Azure Storage '{res.name}' Allows Unencrypted HTTP Traffic",
                        severity=RiskSeverity.HIGH,
                        target_asset=res.arn_or_uri,
                        description="HTTP connections are accepted without redirect or TLS enforcement.",
                        evidence="supports_https_traffic_only=False",
                        remediation="Enforce 'supports_https_traffic_only = true' on the storage account.",
                        cwe_id="CWE-319",
                    )
                )

        # 2. Azure Key Vault
        elif res.resource_type == CloudResourceType.AZURE_KEY_VAULT:
            if not cfg.get("purge_protection_enabled", True):
                findings.append(
                    CloudFinding(
                        id=f"CSPM-AZ-KV-PURGE-{res.name}",
                        finding_type=CloudFindingType.EXPOSED_DEVOPS_CONTROL_PLANE,
                        provider=CloudProvider.AZURE,
                        title=f"Azure Key Vault '{res.name}' Lacks Purge Protection (Ransomware Threat)",
                        severity=RiskSeverity.HIGH,
                        target_asset=res.arn_or_uri,
                        description="Purge protection is disabled. Rogue actors or compromised principals can immediately destroy keys and secrets.",
                        evidence="purge_protection_enabled=False",
                        remediation="Enable purge_protection_enabled = true on the Azure Key Vault resource.",
                        cwe_id="CWE-16",
                    )
                )

            if cfg.get("public_network_access", "Disabled") == "Enabled":
                findings.append(
                    CloudFinding(
                        id=f"CSPM-AZ-KV-NET-{res.name}",
                        finding_type=CloudFindingType.EXPOSED_DEVOPS_CONTROL_PLANE,
                        provider=CloudProvider.AZURE,
                        title=f"Azure Key Vault '{res.name}' Allows Public Network Ingress",
                        severity=RiskSeverity.HIGH,
                        target_asset=res.arn_or_uri,
                        description="Key Vault firewall permits public Internet access rather than enforcing Private Endpoints.",
                        evidence="public_network_access=Enabled",
                        remediation="Disable public network access and deploy Azure Private Link endpoints for Key Vault access.",
                        cwe_id="CWE-284",
                    )
                )

        # 3. Azure Virtual Machines
        elif res.resource_type == CloudResourceType.AZURE_VM:
            if cfg.get("has_public_ip", False) and not cfg.get("nsg_attached", True):
                findings.append(
                    CloudFinding(
                        id=f"CSPM-AZ-VM-PUB-{res.name}",
                        finding_type=CloudFindingType.EXPOSED_CONTAINER_API,
                        provider=CloudProvider.AZURE,
                        title=f"Azure VM '{res.name}' Exposed with Public IP Lacking NSG Protection",
                        severity=RiskSeverity.CRITICAL,
                        target_asset=res.arn_or_uri,
                        description=f"Virtual machine '{res.name}' has a direct public IP and no Network Security Group attached.",
                        evidence="has_public_ip=True, nsg_attached=False",
                        remediation="Attach an NSG with strict IP filtering or route traffic through Azure Bastion.",
                        cwe_id="CWE-284",
                    )
                )

        return findings

    # -------------------------------------------------------------------------
    # GCP Rules
    # -------------------------------------------------------------------------

    def _audit_gcp_resource(self, res: CloudResource) -> list[CloudFinding]:
        findings: list[CloudFinding] = []
        cfg = res.configuration

        # 1. Google Cloud Storage (GCS)
        if res.resource_type == CloudResourceType.GCS_BUCKET:
            if not cfg.get("uniform_bucket_level_access", True):
                findings.append(
                    CloudFinding(
                        id=f"CSPM-GCP-GCS-UBLA-{res.name}",
                        finding_type=CloudFindingType.PUBLIC_STORAGE_BUCKET,
                        provider=CloudProvider.GCP,
                        title=f"GCS Bucket '{res.name}' Uniform Bucket-Level Access Disabled",
                        severity=RiskSeverity.HIGH,
                        target_asset=res.arn_or_uri,
                        description=(
                            f"GCS bucket '{res.name}' uses legacy ACLs rather than uniform Cloud IAM policies, "
                            "increasing risk of accidental public object exposures."
                        ),
                        evidence="uniform_bucket_level_access=False",
                        remediation="Enable uniform bucket-level access: gcloud storage buckets update gs://{bucket} --uniform-bucket-level-access.",
                        cwe_id="CWE-284",
                    )
                )

            members = cfg.get("iam_members", [])
            if (
                any(m in ("allUsers", "allAuthenticatedUsers") for m in members)
                or res.public_access
            ):
                findings.append(
                    CloudFinding(
                        id=f"CSPM-GCP-GCS-PUB-{res.name}",
                        finding_type=CloudFindingType.PUBLIC_STORAGE_BUCKET,
                        provider=CloudProvider.GCP,
                        title=f"GCS Bucket '{res.name}' Publicly Accessible to Internet (allUsers)",
                        severity=RiskSeverity.CRITICAL,
                        target_asset=res.arn_or_uri,
                        description=f"Bucket IAM policy contains '{[m for m in members if 'all' in m]}', granting unauthenticated public reads/writes.",
                        evidence=f"Members={members}",
                        remediation="Remove allUsers and allAuthenticatedUsers from Cloud Storage bucket IAM bindings.",
                        cwe_id="CWE-200",
                    )
                )

        # 2. GCP Compute Engine (GCE)
        elif res.resource_type == CloudResourceType.GCP_COMPUTE_INSTANCE:
            metadata = cfg.get("metadata", {})
            os_login = metadata.get("enable-oslogin", "false").upper()
            if os_login != "TRUE":
                findings.append(
                    CloudFinding(
                        id=f"CSPM-GCP-GCE-OSLOGIN-{res.name}",
                        finding_type=CloudFindingType.EXPOSED_CONTAINER_API,
                        provider=CloudProvider.GCP,
                        title=f"Compute Engine '{res.name}' Lacks OS Login (SSH Key Injection Risk)",
                        severity=RiskSeverity.HIGH,
                        target_asset=res.arn_or_uri,
                        description="OS Login is disabled. VM relies on static metadata SSH keys which can be injected by non-root project users.",
                        evidence=f"enable-oslogin={os_login}",
                        remediation="Set enable-oslogin=TRUE in instance or project metadata.",
                        cwe_id="CWE-287",
                    )
                )

            serial_port = metadata.get("serial-port-enable", "0")
            if serial_port in ("1", "true", "TRUE"):
                findings.append(
                    CloudFinding(
                        id=f"CSPM-GCP-GCE-SERIAL-{res.name}",
                        finding_type=CloudFindingType.EXPOSED_DEVOPS_CONTROL_PLANE,
                        provider=CloudProvider.GCP,
                        title=f"Compute Engine '{res.name}' Interactive Serial Console Port Enabled",
                        severity=RiskSeverity.MEDIUM,
                        target_asset=res.arn_or_uri,
                        description="Serial console port access is enabled, permitting direct unencrypted console debugging access.",
                        evidence="serial-port-enable=true",
                        remediation="Disable serial port access: Set serial-port-enable=0.",
                        cwe_id="CWE-16",
                    )
                )

        # 3. GCP Cloud SQL
        elif res.resource_type == CloudResourceType.GCP_CLOUD_SQL:
            ip_cfg = cfg.get("ip_configuration", {})
            if ip_cfg.get("ipv4_enabled", False):
                auth_nets = ip_cfg.get("authorized_networks", [])
                if any(net in ("0.0.0.0/0", "::/0") for net in auth_nets):
                    findings.append(
                        CloudFinding(
                            id=f"CSPM-GCP-SQL-OPEN-{res.name}",
                            finding_type=CloudFindingType.EXPOSED_DEVOPS_CONTROL_PLANE,
                            provider=CloudProvider.GCP,
                            title=f"Cloud SQL '{res.name}' Authorized Networks Open to 0.0.0.0/0",
                            severity=RiskSeverity.CRITICAL,
                            target_asset=res.arn_or_uri,
                            description=f"Database '{res.name}' exposes database ports (MySQL/Postgres) directly to the entire Internet.",
                            evidence=f"AuthorizedNetworks={auth_nets}",
                            remediation="Remove 0.0.0.0/0 from authorized networks and enforce Private Service Access (PSA).",
                            cwe_id="CWE-284",
                        )
                    )

            if not ip_cfg.get("require_ssl", True):
                findings.append(
                    CloudFinding(
                        id=f"CSPM-GCP-SQL-SSL-{res.name}",
                        finding_type=CloudFindingType.EXPOSED_DEVOPS_CONTROL_PLANE,
                        provider=CloudProvider.GCP,
                        title=f"Cloud SQL '{res.name}' Does Not Require SSL/TLS Connections",
                        severity=RiskSeverity.HIGH,
                        target_asset=res.arn_or_uri,
                        description="Cleartext database connections are permitted, enabling credential interception in transit.",
                        evidence="require_ssl=False",
                        remediation="Enable 'require_ssl = true' and mandate trusted SSL client certificates.",
                        cwe_id="CWE-319",
                    )
                )

        return findings
