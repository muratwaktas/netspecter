"""
NetSpecter Master Multi-Cloud CSPM & CIEM Engine ("CloudSpecter").
Orchestrates posture misconfiguration auditing, graph-based privilege escalation pathfinding,
CIS Foundations Benchmarks evaluation, and automated Policy-as-Code Terraform synthesis
across Amazon Web Services (AWS), Microsoft Azure, and Google Cloud Platform (GCP).
"""

from __future__ import annotations

import logging
import time
from typing import Any

from netspecter.cloud.cis_benchmarks import CISBenchmarkEvaluator
from netspecter.cloud.cloud_graph import CrossCloudAttackGraphEngine
from netspecter.cloud.cspm_auditor import CSPMAuditor
from netspecter.cloud.cspm_models import (
    CISComplianceReport,
    CloudProvider,
    CloudResource,
    CloudResourceType,
    CloudSecurityReport,
    IAMPolicyStatement,
    IAMPrincipal,
    IAMPrincipalType,
    PrivilegeEscalationVector,
)
from netspecter.cloud.iam_escalation import IAMEscalationEngine
from netspecter.cloud.terraform_remediator import TerraformRemediator

logger = logging.getLogger("netspecter.cloud.orchestrator")


class CloudSpecterEngine:
    """Enterprise-grade Multi-Cloud CSPM & CIEM Attack Graph Assessment Engine."""

    def __init__(
        self,
        cspm_auditor: CSPMAuditor | None = None,
        iem_engine: IAMEscalationEngine | None = None,
        cis_evaluator: CISBenchmarkEvaluator | None = None,
        graph_engine: CrossCloudAttackGraphEngine | None = None,
        remediator: TerraformRemediator | None = None,
    ) -> None:
        self.cspm_auditor = cspm_auditor or CSPMAuditor()
        self.iem_engine = iem_engine or IAMEscalationEngine()
        self.cis_evaluator = cis_evaluator or CISBenchmarkEvaluator()
        self.graph_engine = graph_engine or CrossCloudAttackGraphEngine()
        self.remediator = remediator or TerraformRemediator()

    def audit_environment(
        self,
        resources: list[CloudResource],
        principals: list[IAMPrincipal],
        provider: CloudProvider = CloudProvider.AWS,
        target_name: str = "Production-Cloud-Environment",
        account_metadata: dict[str, Any] | None = None,
    ) -> CloudSecurityReport:
        """
        Execute comprehensive security assessment across resources and identities.

        Args:
            resources: Cloud resources to audit (Storage, Compute, DBs, Vaults).
            principals: IAM entities to evaluate for privilege escalation.
            provider: CloudProvider (AWS, AZURE, GCP).
            target_name: Name or ID of evaluated cloud account/subscription/project.
            account_metadata: Account-level attributes (root MFA, log status, etc.).

        Returns:
            CloudSecurityReport with findings, escalation vectors, CIS benchmarks, and attack graph.
        """
        start_time = time.perf_counter()
        logger.info(
            "Starting CloudSpecter audit for target '%s' (Provider: %s)...",
            target_name,
            provider.value,
        )

        # 1. CSPM Posture Audit
        cspm_findings = self.cspm_auditor.audit_resources(resources)

        # 2. CIEM Privilege Escalation Analysis
        escalation_vectors: list[PrivilegeEscalationVector] = []
        for p in principals:
            escalation_vectors.extend(self.iem_engine.evaluate_principal(p))

        # 3. Multi-hop Escalation Chains
        chains = self.iem_engine.find_multi_hop_chains(principals)

        # 4. CIS Benchmarks Evaluation
        cis_reports: dict[str, CISComplianceReport] = {}
        if provider == CloudProvider.AWS:
            cis_rep = self.cis_evaluator.evaluate_aws(resources, principals, account_metadata)
            cis_reports["CIS AWS Foundations v3.0"] = cis_rep
        elif provider == CloudProvider.AZURE:
            cis_rep = self.cis_evaluator.evaluate_azure(resources, account_metadata)
            cis_reports["CIS Microsoft Azure Foundations v2.1"] = cis_rep
        elif provider == CloudProvider.GCP:
            cis_rep = self.cis_evaluator.evaluate_gcp(resources, account_metadata)
            cis_reports["CIS Google Cloud Platform Foundation v3.0"] = cis_rep

        # Also ingest failed CIS findings
        for rep in cis_reports.values():
            for item in rep.items:
                cf = item.to_cloud_finding()
                if cf:
                    cspm_findings.append(cf)

        # 5. Build Cross-Cloud Attack Graph
        attack_graph = self.graph_engine.build_full_attack_graph(
            resources=resources,
            principals=principals,
            escalations=escalation_vectors,
            chains=chains,
        )

        # 6. Synthesize Terraform & Policy Remediation Bundle
        terraform_fixes = self.remediator.generate_remediation_bundle(
            findings=cspm_findings,
            resources=resources,
        )

        duration = time.perf_counter() - start_time

        return CloudSecurityReport(
            target=target_name,
            provider=provider,
            scanned_resources_count=len(resources),
            scanned_principals_count=len(principals),
            cspm_findings=cspm_findings,
            ciem_escalations=escalation_vectors,
            ciem_chains=chains,
            cis_reports=cis_reports,
            attack_graph=attack_graph,
            terraform_remediations=terraform_fixes,
            duration_seconds=round(duration, 3),
        )

    def generate_demo_assessment(
        self,
        provider: CloudProvider = CloudProvider.AWS,
        target_name: str = "Production-Cloud-Environment",
    ) -> CloudSecurityReport:
        """
        Synthesize a demo cloud environment and audit it to produce a complete CloudSecurityReport.
        """
        resources, principals, metadata = self.generate_demo_environment(provider=provider)
        return self.audit_environment(
            resources=resources,
            principals=principals,
            provider=provider,
            target_name=target_name,
            account_metadata=metadata,
        )

    def generate_demo_environment(
        self, provider: CloudProvider = CloudProvider.AWS
    ) -> tuple[list[CloudResource], list[IAMPrincipal], dict[str, Any]]:
        """
        Construct a rich demonstration environment with realistic cloud assets and IAM flaws.
        """
        resources: list[CloudResource] = []
        principals: list[IAMPrincipal] = []
        metadata: dict[str, Any] = {}

        if provider == CloudProvider.AWS:
            metadata = {"root_mfa_enabled": False}

            # S3 bucket with public access block disabled
            resources.append(
                CloudResource(
                    name="corp-financial-backups",
                    arn_or_uri="arn:aws:s3:::corp-financial-backups",
                    resource_type=CloudResourceType.S3_BUCKET,
                    provider=CloudProvider.AWS,
                    public_access=True,
                    encrypted=False,
                    tls_enforced=False,
                    configuration={
                        "block_public_access": {
                            "block_public_acls": False,
                            "block_public_policy": False,
                            "ignore_public_acls": False,
                            "restrict_public_buckets": False,
                        },
                        "server_side_encryption": None,
                        "enforce_ssl": False,
                    },
                )
            )

            # EC2 instance with IMDSv1 enabled and open SSH
            resources.append(
                CloudResource(
                    name="frontend-web-app",
                    arn_or_uri="arn:aws:ec2:us-east-1:112233445566:instance/i-0a1b2c3d4e5f6g7h8",
                    resource_type=CloudResourceType.EC2_INSTANCE,
                    provider=CloudProvider.AWS,
                    imds_v2_required=False,
                    encrypted=False,
                    configuration={
                        "metadata_options": {
                            "http_tokens": "optional",
                            "http_put_response_hop_limit": 2,
                        },
                        "security_group_ingress": [{"cidr": "0.0.0.0/0", "port": 22}],
                        "iam_instance_profile": "EC2WebRole",
                        "ebs_encrypted": False,
                    },
                )
            )

            # RDS instance publicly accessible
            resources.append(
                CloudResource(
                    name="prod-customer-db",
                    arn_or_uri="arn:aws:rds:us-east-1:112233445566:db:prod-customer-db",
                    resource_type=CloudResourceType.RDS_INSTANCE,
                    provider=CloudProvider.AWS,
                    public_access=True,
                    encrypted=False,
                    configuration={
                        "publicly_accessible": True,
                        "storage_encrypted": False,
                    },
                )
            )

            # IAM Principals with privilege escalation vectors
            # 1. Developer with PassRole + Lambda CreateFunction
            principals.append(
                IAMPrincipal(
                    name="junior-dev",
                    arn_or_id="arn:aws:iam::112233445566:user/junior-dev",
                    principal_type=IAMPrincipalType.USER,
                    provider=CloudProvider.AWS,
                    statements=[
                        IAMPolicyStatement(
                            effect="Allow",
                            actions=[
                                "iam:PassRole",
                                "lambda:CreateFunction",
                                "lambda:InvokeFunction",
                            ],
                            resources=["*"],
                        )
                    ],
                    assumable_roles=["CloudOperatorRole"],
                )
            )

            # 2. Operator Role with CreatePolicyVersion
            principals.append(
                IAMPrincipal(
                    name="CloudOperatorRole",
                    arn_or_id="arn:aws:iam::112233445566:role/CloudOperatorRole",
                    principal_type=IAMPrincipalType.ROLE,
                    provider=CloudProvider.AWS,
                    statements=[
                        IAMPolicyStatement(
                            effect="Allow",
                            actions=["iam:CreatePolicyVersion"],
                            resources=["*"],
                        )
                    ],
                )
            )

            # 3. SuperAdmin
            principals.append(
                IAMPrincipal(
                    name="SecOpsAdmin",
                    arn_or_id="arn:aws:iam::112233445566:user/SecOpsAdmin",
                    principal_type=IAMPrincipalType.USER,
                    provider=CloudProvider.AWS,
                    is_admin=True,
                )
            )

        elif provider == CloudProvider.AZURE:
            resources.append(
                CloudResource(
                    name="corpdataanalytics",
                    arn_or_uri="/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Storage/storageAccounts/corpdataanalytics",
                    resource_type=CloudResourceType.AZURE_STORAGE_CONTAINER,
                    provider=CloudProvider.AZURE,
                    public_access=True,
                    configuration={
                        "allow_blob_public_access": True,
                        "minimum_tls_version": "TLS1_0",
                        "supports_https_traffic_only": False,
                    },
                )
            )
            resources.append(
                CloudResource(
                    name="corp-secrets-vault",
                    arn_or_uri="/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.KeyVault/vaults/corp-secrets-vault",
                    resource_type=CloudResourceType.AZURE_KEY_VAULT,
                    provider=CloudProvider.AZURE,
                    configuration={
                        "purge_protection_enabled": False,
                        "public_network_access": "Enabled",
                    },
                )
            )
            principals.append(
                IAMPrincipal(
                    name="app-service-identity",
                    arn_or_id="/subscriptions/sub1/providers/Microsoft.ManagedIdentity/userAssignedIdentities/app-id",
                    principal_type=IAMPrincipalType.MANAGED_IDENTITY,
                    provider=CloudProvider.AZURE,
                    statements=[
                        IAMPolicyStatement(
                            effect="Allow",
                            actions=["Microsoft.Authorization/roleAssignments/write"],
                            resources=["*"],
                        )
                    ],
                )
            )

        elif provider == CloudProvider.GCP:
            resources.append(
                CloudResource(
                    name="prod-analytics-raw-bucket",
                    arn_or_uri="gs://prod-analytics-raw-bucket",
                    resource_type=CloudResourceType.GCS_BUCKET,
                    provider=CloudProvider.GCP,
                    public_access=True,
                    configuration={
                        "uniform_bucket_level_access": False,
                        "iam_members": ["allUsers"],
                    },
                )
            )
            resources.append(
                CloudResource(
                    name="billing-database-pg",
                    arn_or_uri="//cloudsql.googleapis.com/projects/corp-prod/instances/billing-database-pg",
                    resource_type=CloudResourceType.GCP_CLOUD_SQL,
                    provider=CloudProvider.GCP,
                    configuration={
                        "ip_configuration": {
                            "ipv4_enabled": True,
                            "authorized_networks": ["0.0.0.0/0"],
                            "require_ssl": False,
                        }
                    },
                )
            )
            principals.append(
                IAMPrincipal(
                    name="cicd-runner@corp-prod.iam.gserviceaccount.com",
                    arn_or_id="projects/corp-prod/serviceAccounts/cicd-runner@corp-prod.iam.gserviceaccount.com",
                    principal_type=IAMPrincipalType.SERVICE_ACCOUNT,
                    provider=CloudProvider.GCP,
                    statements=[
                        IAMPolicyStatement(
                            effect="Allow",
                            actions=["iam.serviceAccounts.actAs", "compute.instances.create"],
                            resources=["*"],
                        )
                    ],
                )
            )

        return resources, principals, metadata
