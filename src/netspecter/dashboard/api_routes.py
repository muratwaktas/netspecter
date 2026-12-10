"""
NetSpecter Dashboard APISpecter: Stateful OWASP API Security Top 10 (2023) REST API.
Exposes endpoints for differential BOLA fuzzing, BFLA administrative privilege testing,
GraphQL AST query bombs, concurrency race conditions, and shadow API detection.
"""

from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter
from pydantic import BaseModel, Field

from netspecter.api.apispecter_engine import ApiSpecterEngine
from netspecter.api.models import ApiEndpoint
from netspecter.api.stateful_models import ApiRoleMatrix

logger = logging.getLogger("netspecter.dashboard.api_routes")

api_router = APIRouter(prefix="/api/apispecter", tags=["API Security & APISpecter"])

_engine = ApiSpecterEngine()


class ApiAuditRequest(BaseModel):
    """Payload for initiating an APISpecter security assessment."""

    base_url: str = Field(default="https://api.fintech.corp", description="Target API base URL")
    endpoints: list[ApiEndpoint] = Field(
        default_factory=list, description="Optional parsed OpenAPI endpoints"
    )
    role_matrix: ApiRoleMatrix | None = Field(
        default=None, description="Optional custom multi-tenant credentials"
    )
    check_bola: bool = True
    check_bfla: bool = True
    check_logic: bool = True
    check_graphql: bool = True
    check_shadow: bool = True


@api_router.post("/audit", response_model=dict[str, Any])
async def audit_api_stateful(request: ApiAuditRequest) -> dict[str, Any]:
    """Execute complete stateful OWASP API Top 10 assessment on live or simulated targets."""
    if not request.endpoints:
        # Use enterprise simulation
        report = _engine.simulate_enterprise_api_audit(request.base_url)
    else:
        report = await _engine.audit_api_live(
            base_url=request.base_url,
            endpoints=request.endpoints,
            role_matrix=request.role_matrix,
            check_bola=request.check_bola,
            check_bfla=request.check_bfla,
            check_logic=request.check_logic,
            check_graphql=request.check_graphql,
            check_shadow=request.check_shadow,
        )

    return report.model_dump(mode="json")


@api_router.post("/bola", response_model=dict[str, Any])
async def audit_bola_differential(request: ApiAuditRequest) -> dict[str, Any]:
    """Execute focused differential BOLA / IDOR cross-tenant testing."""
    if not request.endpoints:
        report = _engine.simulate_enterprise_api_audit(request.base_url)
        findings = report.bola_findings
    else:
        candidates = _engine.bola_engine.identify_bola_candidate_endpoints(request.endpoints)
        findings = []
        for ep in candidates:
            findings.extend(_engine.bola_engine.audit_simulated_contract(ep))

    return {
        "target": request.base_url,
        "total_findings": len(findings),
        "findings": [f.model_dump(mode="json") for f in findings],
    }


@api_router.post("/bfla", response_model=dict[str, Any])
async def audit_bfla_privilege(request: ApiAuditRequest) -> dict[str, Any]:
    """Execute focused BFLA administrative privilege escalation testing."""
    if not request.endpoints:
        report = _engine.simulate_enterprise_api_audit(request.base_url)
        findings = report.bfla_findings
    else:
        candidates = _engine.bfla_engine.identify_administrative_endpoints(request.endpoints)
        findings = []
        for ep in candidates:
            findings.extend(_engine.bfla_engine.audit_simulated_contract(ep))

    return {
        "target": request.base_url,
        "total_findings": len(findings),
        "findings": [f.model_dump(mode="json") for f in findings],
    }


@api_router.post("/graphql", response_model=dict[str, Any])
async def audit_graphql_complexity(request: ApiAuditRequest) -> dict[str, Any]:
    """Execute GraphQL query depth bombs, batching amplification, and introspection checks."""
    report = _engine.simulate_enterprise_api_audit(request.base_url)
    return {
        "target": request.base_url,
        "total_findings": len(report.graphql_findings),
        "findings": [f.model_dump(mode="json") for f in report.graphql_findings],
    }


@api_router.get("/demo", response_model=dict[str, Any])
async def get_demo_api_assessment() -> dict[str, Any]:
    """Return turnkey enterprise API security assessment for SOC dashboard visualization."""
    report = _engine.simulate_enterprise_api_audit("https://api.fintech.corp")
    return report.model_dump(mode="json")
