"""
NetSpecter Dashboard SOAR & Purple Team REST API Routes.
Exposes real-time incident containment playbooks, SIEM streaming integrations,
MITRE D3FEND countermeasure matrices, and Purple Team posture evaluation to the Web SOC Dashboard.
"""

from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field

from netspecter.soar import (
    D3fendMatrixEngine,
    PlaybookEngine,
    PurpleTeamEvaluator,
    SiemFormat,
    SiemStreamer,
    SpecterSoarEngine,
)

logger = logging.getLogger(__name__)

soar_router = APIRouter(prefix="/api/soar", tags=["SOAR & Purple Team"])


class PlaybookExecuteRequest(BaseModel):
    """Request payload for executing or simulating an incident containment playbook."""

    target_params: dict[str, str] = Field(default_factory=dict)
    dry_run: bool = True
    approved: bool = True


class SiemStreamRequest(BaseModel):
    """Request payload for streaming or testing SIEM event export."""

    format: SiemFormat = SiemFormat.ECS
    endpoint: str = "https://siem.corp/api/v1/events"
    auth_token: str | None = None
    dry_run: bool = True
    findings: list[dict[str, Any]] = Field(default_factory=list)


class PurpleEvalRequest(BaseModel):
    """Request payload for initiating Purple Team posture analysis."""

    target: str = "enterprise.corp"
    techniques: list[str] = Field(default_factory=list)


@soar_router.get("/playbooks")
async def list_playbooks() -> dict[str, Any]:
    """Retrieve all available automated and manual incident containment playbooks."""
    playbooks = PlaybookEngine.list_playbooks()
    return {
        "total": len(playbooks),
        "playbooks": [pb.model_dump(mode="json") for pb in playbooks],
    }


@soar_router.get("/playbooks/{playbook_id}")
async def get_playbook(playbook_id: str) -> dict[str, Any]:
    """Fetch details of a specific incident response playbook."""
    pb = PlaybookEngine.get_playbook(playbook_id)
    if not pb:
        raise HTTPException(status_code=404, detail=f"Playbook '{playbook_id}' not found.")
    return pb.model_dump(mode="json")


@soar_router.post("/playbooks/{playbook_id}/execute")
async def execute_playbook(
    playbook_id: str,
    request: PlaybookExecuteRequest,
) -> dict[str, Any]:
    """Execute or simulate an automated containment workflow."""
    pb = PlaybookEngine.get_playbook(playbook_id)
    if not pb:
        raise HTTPException(status_code=404, detail=f"Playbook '{playbook_id}' not found.")

    res = PlaybookEngine.execute_playbook(
        playbook_or_id=pb,
        target_params=request.target_params,
        dry_run=request.dry_run,
        approved=request.approved,
    )
    return res.model_dump(mode="json")


@soar_router.post("/playbooks/{playbook_id}/script")
async def generate_playbook_script(
    playbook_id: str,
    request: PlaybookExecuteRequest,
) -> dict[str, Any]:
    """Generate turnkey executable Bash or PowerShell containment script."""
    pb = PlaybookEngine.get_playbook(playbook_id)
    if not pb:
        raise HTTPException(status_code=404, detail=f"Playbook '{playbook_id}' not found.")

    script_text = PlaybookEngine.generate_containment_script(
        playbook_or_id=pb,
        target_params=request.target_params,
    )
    return {
        "playbook_id": pb.playbook_id,
        "playbook_name": pb.name,
        "script": script_text,
    }


@soar_router.get("/d3fend")
async def get_d3fend_matrix(
    technique: list[str] = Query(default=[]),
) -> dict[str, Any]:
    """Evaluate MITRE D3FEND defensive countermeasures for given ATT&CK techniques."""
    tech_list = technique or ["T1059.001", "T1003.001", "T1190", "T1078.004", "T1486", "T1071.004"]
    matrix = D3fendMatrixEngine.evaluate_matrix(attack_techniques=tech_list)
    return matrix.model_dump(mode="json")


@soar_router.post("/purple/evaluate")
async def evaluate_purple_team(request: PurpleEvalRequest) -> dict[str, Any]:
    """Run Purple Team posture evaluation calculating detection coverage, MTTD, MTTR, and blindspots."""
    report = PurpleTeamEvaluator.evaluate_purple_team_posture(
        target=request.target,
        tested_technique_ids=request.techniques or None,
    )
    return report.model_dump(mode="json")


@soar_router.post("/siem/stream")
async def stream_siem_events(request: SiemStreamRequest) -> dict[str, Any]:
    """Format and stream or simulate security findings to enterprise SIEM/XDR."""
    sample_findings = request.findings or [
        {
            "id": "API-BOLA-8812",
            "title": "Broken Object Level Authorization on /api/v1/users/{id}",
            "severity": "HIGH",
            "category": "BOLA",
            "url": "https://enterprise.corp/api/v1/users/99",
            "endpoint": "/api/v1/users/{id}",
            "description": "Unauthorized access to cross-tenant user records.",
            "remediation": "Validate user context claims.",
            "cve_id": "",
        }
    ]

    logs = await SiemStreamer.batch_stream_findings(
        findings=sample_findings,
        format_type=request.format,
        endpoint=request.endpoint,
        auth_token=request.auth_token,
        dry_run=request.dry_run,
    )
    return {
        "format": request.format.value,
        "total_streamed": len(logs),
        "logs": [entry.model_dump(mode="json") for entry in logs],
    }


@soar_router.get("/demo")
async def get_demo_report() -> dict[str, Any]:
    """Generate and return a fully orchestrated demonstration SOAR report."""
    rep = await SpecterSoarEngine.generate_demo_report_async(target="enterprise.corp")
    return rep.model_dump(mode="json")
