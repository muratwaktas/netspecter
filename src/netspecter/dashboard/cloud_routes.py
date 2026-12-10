"""
NetSpecter Dashboard Multi-Cloud Security Operations Center (SOC) REST Routes.
Exposes endpoints for CSPM posture auditing, CIEM privilege escalation pathfinding,
CIS Cloud Foundations compliance benchmarks, Cytoscape attack graphs, and Terraform synthesis.
"""

from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter
from pydantic import BaseModel, Field

from netspecter.cloud.cspm_models import (
    CloudProvider,
    CloudResource,
    IAMPrincipal,
)
from netspecter.cloud.orchestrator import CloudSpecterEngine

logger = logging.getLogger("netspecter.dashboard.cloud_routes")

cloud_router = APIRouter(prefix="/api/cloud", tags=["Cloud Security & CIEM"])

_engine = CloudSpecterEngine()


class CloudAuditRequest(BaseModel):
    """Payload for initiating a multi-cloud CSPM and CIEM audit."""

    provider: str = Field(default="aws", description="Cloud provider: aws, azure, or gcp")
    target_name: str = Field(
        default="Production-Cloud-Environment", description="Account/Subscription/Project ID"
    )
    resources: list[CloudResource] = Field(
        default_factory=list, description="Optional custom cloud resources"
    )
    principals: list[IAMPrincipal] = Field(
        default_factory=list, description="Optional custom IAM principals"
    )
    account_metadata: dict[str, Any] = Field(
        default_factory=dict, description="Account-level security settings"
    )


class GraphGenerationRequest(BaseModel):
    """Request payload for generating cross-cloud attack graphs."""

    provider: str = Field(default="aws", description="Cloud provider: aws, azure, or gcp")


@cloud_router.post("/cspm/audit", response_model=dict[str, Any])
async def audit_cloud_posture(request: CloudAuditRequest) -> dict[str, Any]:
    """Execute comprehensive CSPM and CIEM audit on supplied or simulated infrastructure."""
    prov_str = request.provider.lower()
    prov_enum = (
        CloudProvider.AWS
        if prov_str == "aws"
        else (CloudProvider.AZURE if prov_str == "azure" else CloudProvider.GCP)
    )

    resources = request.resources
    principals = request.principals
    metadata = request.account_metadata

    if not resources and not principals:
        # Use realistic environment generator
        resources, principals, metadata = _engine.generate_demo_environment(prov_enum)

    report = _engine.audit_environment(
        resources=resources,
        principals=principals,
        provider=prov_enum,
        target_name=request.target_name,
        account_metadata=metadata,
    )

    return report.model_dump(mode="json")


@cloud_router.post("/ciem/escalations", response_model=dict[str, Any])
async def analyze_ciem_escalations(request: CloudAuditRequest) -> dict[str, Any]:
    """Analyze IAM principals for single-step and multi-hop privilege escalation vectors."""
    prov_str = request.provider.lower()
    prov_enum = (
        CloudProvider.AWS
        if prov_str == "aws"
        else (CloudProvider.AZURE if prov_str == "azure" else CloudProvider.GCP)
    )

    principals = request.principals
    if not principals:
        _, principals, _ = _engine.generate_demo_environment(prov_enum)

    escalations = []
    for p in principals:
        escalations.extend(_engine.iem_engine.evaluate_principal(p))

    chains = _engine.iem_engine.find_multi_hop_chains(principals)

    return {
        "provider": prov_enum.value,
        "total_principals": len(principals),
        "total_escalations": len(escalations),
        "total_chains": len(chains),
        "escalation_vectors": [e.model_dump(mode="json") for e in escalations],
        "chains": [c.model_dump(mode="json") for c in chains],
    }


@cloud_router.post("/cis/evaluate", response_model=dict[str, Any])
async def evaluate_cis_benchmark(request: CloudAuditRequest) -> dict[str, Any]:
    """Evaluate configuration against CIS Cloud Foundations Benchmarks (AWS, Azure, GCP)."""
    prov_str = request.provider.lower()
    prov_enum = (
        CloudProvider.AWS
        if prov_str == "aws"
        else (CloudProvider.AZURE if prov_str == "azure" else CloudProvider.GCP)
    )

    resources = request.resources
    principals = request.principals
    metadata = request.account_metadata

    if not resources and not principals:
        resources, principals, metadata = _engine.generate_demo_environment(prov_enum)

    report = _engine.audit_environment(
        resources=resources,
        principals=principals,
        provider=prov_enum,
        account_metadata=metadata,
    )

    return {
        "provider": prov_enum.value,
        "cis_reports": {k: v.model_dump(mode="json") for k, v in report.cis_reports.items()},
    }


@cloud_router.post("/graph/generate", response_model=dict[str, Any])
async def generate_attack_graph(request: GraphGenerationRequest) -> dict[str, Any]:
    """Generate cross-cloud attack graph and export Cytoscape.js JSON format."""
    prov_str = request.provider.lower()
    prov_enum = (
        CloudProvider.AWS
        if prov_str == "aws"
        else (CloudProvider.AZURE if prov_str == "azure" else CloudProvider.GCP)
    )

    resources, principals, metadata = _engine.generate_demo_environment(prov_enum)
    report = _engine.audit_environment(
        resources=resources,
        principals=principals,
        provider=prov_enum,
        account_metadata=metadata,
    )

    return {
        "provider": prov_enum.value,
        "cytoscape": report.attack_graph.to_cytoscape_json(),
        "critical_paths": report.attack_graph.critical_paths,
        "total_nodes": len(report.attack_graph.nodes),
        "total_edges": len(report.attack_graph.edges),
    }


@cloud_router.post("/remediate/terraform", response_model=dict[str, Any])
async def generate_terraform_fixes(request: CloudAuditRequest) -> dict[str, Any]:
    """Generate Policy-as-Code Terraform modules and AWS Service Control Policies."""
    prov_str = request.provider.lower()
    prov_enum = (
        CloudProvider.AWS
        if prov_str == "aws"
        else (CloudProvider.AZURE if prov_str == "azure" else CloudProvider.GCP)
    )

    resources = request.resources
    principals = request.principals
    metadata = request.account_metadata

    if not resources and not principals:
        resources, principals, metadata = _engine.generate_demo_environment(prov_enum)

    report = _engine.audit_environment(
        resources=resources,
        principals=principals,
        provider=prov_enum,
        account_metadata=metadata,
    )

    return {
        "provider": prov_enum.value,
        "total_artifacts": len(report.terraform_remediations),
        "artifacts": report.terraform_remediations,
    }


@cloud_router.get("/demo", response_model=dict[str, Any])
async def get_demo_assessment() -> dict[str, Any]:
    """Return pre-computed comprehensive multi-cloud security assessment for SOC dashboard."""
    resources, principals, metadata = _engine.generate_demo_environment(CloudProvider.AWS)
    report = _engine.audit_environment(
        resources=resources,
        principals=principals,
        provider=CloudProvider.AWS,
        target_name="AWS-Enterprise-Production-112233445566",
        account_metadata=metadata,
    )
    return report.model_dump(mode="json")
