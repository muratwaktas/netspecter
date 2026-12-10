"""
NetSpecter Cloud, Container & Identity Security Module.
Provides reconnaissance, posture management (CSPM), CIEM privilege escalation pathfinding,
and cross-cloud attack graph synthesis across Amazon Web Services (AWS), Microsoft Azure,
and Google Cloud Platform (GCP).
"""

from __future__ import annotations

from netspecter.cloud.buckets import CloudBucketAuditor
from netspecter.cloud.cis_benchmarks import CISBenchmarkEvaluator
from netspecter.cloud.cloud_graph import CrossCloudAttackGraphEngine
from netspecter.cloud.containers import ContainerMicroserviceAuditor
from netspecter.cloud.cspm_auditor import CSPMAuditor
from netspecter.cloud.cspm_models import (
    CISBenchmarkItem,
    CISBenchmarkStatus,
    CISComplianceReport,
    CloudAttackGraph,
    CloudGraphEdge,
    CloudGraphNode,
    CloudResource,
    CloudResourceType,
    CloudSecurityReport,
    EscalationChain,
    IAMPolicyStatement,
    IAMPrincipal,
    IAMPrincipalType,
    PrivilegeEscalationVector,
)
from netspecter.cloud.devops import DevOpsAuditor
from netspecter.cloud.engine import AsyncCloudAuditor
from netspecter.cloud.iam_escalation import IAMEscalationEngine
from netspecter.cloud.imds import CloudMetadataAuditor
from netspecter.cloud.jwt import JwtSecurityAuditor
from netspecter.cloud.models import (
    BucketFinding,
    BucketStatus,
    CloudAuditReport,
    CloudFinding,
    CloudFindingType,
    CloudProvider,
)
from netspecter.cloud.orchestrator import CloudSpecterEngine
from netspecter.cloud.serverless import ServerlessAuditor
from netspecter.cloud.terraform_remediator import TerraformRemediator

__all__ = [
    "AsyncCloudAuditor",
    "BucketFinding",
    "BucketStatus",
    "CISBenchmarkEvaluator",
    "CISBenchmarkItem",
    "CISBenchmarkStatus",
    "CISComplianceReport",
    "CloudAttackGraph",
    "CloudAuditReport",
    "CloudBucketAuditor",
    "CloudFinding",
    "CloudFindingType",
    "CloudGraphEdge",
    "CloudGraphNode",
    "CloudMetadataAuditor",
    "CloudProvider",
    "CloudResource",
    "CloudResourceType",
    "CloudSecurityReport",
    "CloudSpecterEngine",
    "ContainerMicroserviceAuditor",
    "CrossCloudAttackGraphEngine",
    "CSPMAuditor",
    "DevOpsAuditor",
    "EscalationChain",
    "IAMEscalationEngine",
    "IAMPolicyStatement",
    "IAMPrincipal",
    "IAMPrincipalType",
    "JwtSecurityAuditor",
    "PrivilegeEscalationVector",
    "ServerlessAuditor",
    "TerraformRemediator",
]
