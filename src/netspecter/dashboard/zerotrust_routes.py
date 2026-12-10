"""
NetSpecter Dashboard Zero Trust Architecture & Microsegmentation REST API Routes.
Exposes NIST SP 800-207 audits, microsegmentation blast radius simulations,
and service mesh mTLS evaluations to the Web SOC Dashboard.
"""

from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter
from pydantic import BaseModel, Field

from netspecter.zerotrust import (
    BlastRadiusEngine,
    NistZtaCatalog,
    ZeroTrustPolicyAuditor,
    ZeroTrustSpecterEngine,
)

logger = logging.getLogger(__name__)

zerotrust_router = APIRouter(prefix="/api/zerotrust", tags=["Zero Trust Architecture (ZTA)"])


class ZtaEvaluateRequest(BaseModel):
    """Request payload for running NIST SP 800-207 evaluation."""

    target: str = "enterprise.corp"
    signals: dict[str, Any] = Field(default_factory=dict)
    entrypoint: str = "workload-web-frontend"


class BlastRadiusRequest(BaseModel):
    """Request payload for running microsegmentation blast radius analysis."""

    entrypoint: str = "workload-web-frontend"
    enforce_pep_strictly: bool = False


class MeshAuditRequest(BaseModel):
    """Request payload for auditing service mesh policies."""

    manifests: str = ""
    mesh_flavor: str = "Istio"


@zerotrust_router.get("/overview")
async def get_zerotrust_overview() -> dict[str, Any]:
    """Retrieve cataloged NIST SP 800-207 criteria and standard topology nodes."""
    criteria = NistZtaCatalog.get_all_criteria()
    topology = BlastRadiusEngine.get_default_topology()
    return {
        "total_criteria": len(criteria),
        "criteria": [c.model_dump(mode="json") for c in criteria],
        "default_topology_workloads": [w.model_dump(mode="json") for w in topology],
    }


@zerotrust_router.post("/evaluate")
async def evaluate_architecture(request: ZtaEvaluateRequest) -> dict[str, Any]:
    """Evaluate enterprise architecture against the 7 NIST SP 800-207 tenets & 5 CISA pillars."""
    rep = ZeroTrustSpecterEngine.evaluate_zero_trust(
        target=request.target,
        observed_signals=request.signals,
        entrypoint_node=request.entrypoint,
    )
    return rep.model_dump(mode="json")


@zerotrust_router.post("/blast-radius")
async def analyze_blast_radius(request: BlastRadiusRequest) -> dict[str, Any]:
    """Calculate quantitative blast radius index and identify critical choke points."""
    analysis = BlastRadiusEngine.analyze_blast_radius(
        entrypoint_id=request.entrypoint,
        enforce_pep_strictly=request.enforce_pep_strictly,
    )
    return analysis.model_dump(mode="json")


@zerotrust_router.post("/mesh-audit")
async def audit_service_mesh(request: MeshAuditRequest) -> dict[str, Any]:
    """Audit service mesh mTLS mode and Layer 7 default-deny authorization rules."""
    audit = ZeroTrustPolicyAuditor.audit_service_mesh(
        raw_manifests=request.manifests,
        mesh_flavor=request.mesh_flavor,
    )
    return audit.model_dump(mode="json")


@zerotrust_router.get("/demo")
async def get_demo_report() -> dict[str, Any]:
    """Generate and return a fully populated demonstration Zero Trust report."""
    rep = ZeroTrustSpecterEngine.generate_demo_report("enterprise-demo.corp")
    return rep.model_dump(mode="json")
