"""
NetSpecter Software Supply Chain & CI/CD Pipeline Security Package.
Provides automated auditing for GitHub Actions / GitLab CI workflows, OIDC cloud federation,
and package manifest dependency confusion vulnerabilities.
"""

from netspecter.supplychain.dependency_confusion import DependencyConfusionAuditor
from netspecter.supplychain.engine import SupplyChainEngine
from netspecter.supplychain.models import (
    DependencyConfusionRisk,
    OIDCFederationRisk,
    SupplyChainAuditReport,
    SupplyChainFinding,
    SupplyChainFindingType,
    WorkflowAnalysis,
)
from netspecter.supplychain.oidc_auditor import OIDCAuditor
from netspecter.supplychain.workflow_auditor import WorkflowAuditor

__all__ = [
    "SupplyChainEngine",
    "WorkflowAuditor",
    "OIDCAuditor",
    "DependencyConfusionAuditor",
    "SupplyChainFinding",
    "SupplyChainFindingType",
    "WorkflowAnalysis",
    "OIDCFederationRisk",
    "DependencyConfusionRisk",
    "SupplyChainAuditReport",
]
