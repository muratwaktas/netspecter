"""
NetSpecter Dashboard REST Endpoints: Breach and Attack Simulation (BAS) & MITRE ATT&CK.
Exposes Adversary Emulation campaigns, enterprise matrix navigation, Sigma defense pack exports,
and regulatory compliance mapping to the Web SOC Dashboard.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException, Query, Response
from pydantic import BaseModel, Field

from netspecter.bas.catalog import get_all_techniques, get_technique
from netspecter.bas.engine import bas_engine
from netspecter.bas.models import CampaignReport
from netspecter.bas.profiles import get_profile, list_profiles
from netspecter.dashboard.storage import scan_storage

bas_router = APIRouter(prefix="/api/bas", tags=["Breach and Attack Simulation (BAS)"])

# In-memory storage for executed adversary emulation campaigns
_campaign_history: dict[str, CampaignReport] = {}


class SimulationRequest(BaseModel):
    """Request payload to trigger an adversary emulation campaign."""

    target: str = Field(..., description="Target hostname or IP address")
    profile_id: str = Field(
        default="apt29", description="Adversary profile slug (e.g. 'apt29', 'fin7', 'lockbit3')"
    )
    dry_run: bool = Field(default=True, description="Safe emulation mode (dry run)")
    scan_id: str | None = Field(
        default=None, description="Optional scan ID to correlate discovered findings"
    )


@bas_router.get("/matrix")
async def get_mitre_matrix(campaign_id: str | None = Query(default=None)) -> dict[str, Any]:
    """
    Returns the complete 14-tactic MITRE ATT&CK Enterprise Matrix.
    If campaign_id is provided, overlays detection verdicts and telemetry status.
    """
    campaign: CampaignReport | None = None
    if campaign_id:
        campaign = _campaign_history.get(campaign_id)
        if not campaign:
            raise HTTPException(status_code=404, detail=f"Campaign '{campaign_id}' not found.")

    return bas_engine.get_enterprise_matrix(campaign_report=campaign)


@bas_router.get("/profiles")
async def get_adversary_profiles() -> dict[str, Any]:
    """Retrieves all curated threat actor profiles (APT29, FIN7, Sandworm, Lazarus, LockBit 3.0, Full Spectrum)."""
    profiles = list_profiles()
    return {
        "total": len(profiles),
        "profiles": [p.model_dump(mode="json") for p in profiles],
    }


@bas_router.get("/profiles/{profile_id}")
async def get_adversary_profile_detail(profile_id: str) -> dict[str, Any]:
    """Retrieves detailed profile metadata and its ordered MITRE technique kill-chain."""
    profile = get_profile(profile_id)
    if not profile:
        raise HTTPException(status_code=404, detail=f"Adversary profile '{profile_id}' not found.")

    techniques_detail = []
    for tid in profile.ordered_technique_ids:
        tech = get_technique(tid)
        if tech:
            techniques_detail.append(
                {
                    "technique_id": tech.technique_id,
                    "name": tech.name,
                    "tactic": tech.tactic.value,
                    "tactic_id": tech.tactic.tactic_id,
                    "difficulty": tech.detection_difficulty,
                    "telemetry": tech.telemetry_data_source,
                }
            )

    data = profile.model_dump(mode="json")
    data["playbook_techniques"] = techniques_detail
    return data


@bas_router.post("/simulate")
async def run_simulation(req: SimulationRequest) -> dict[str, Any]:
    """
    Executes or simulates a multi-stage adversary campaign against a target or scan findings.
    Returns defensive detection scorecards, compliance impacts, and Sigma defense rules.
    """
    target_findings: list[dict[str, Any]] = []

    effective_target = req.target

    # Correlate findings from real scan if scan_id provided
    if req.scan_id:
        scan_detail = None
        if req.scan_id.lower() == "latest":
            scans = await scan_storage.list_scans()
            if scans:
                scan_detail = await scan_storage.get_scan(scans[0].id)
        else:
            scan_detail = await scan_storage.get_scan(req.scan_id)

        if scan_detail:
            if not effective_target or effective_target in (
                "target.corp",
                "127.0.0.1",
                "example.com",
            ):
                if scan_detail.target:
                    effective_target = scan_detail.target

            # Extract web findings and service findings
            for wf in scan_detail.findings:
                target_findings.append(wf.model_dump(mode="json"))
            for h in scan_detail.hosts:
                for p in h.ports:
                    if p.service:
                        target_findings.append(
                            {
                                "title": f"Open Service: {p.service.name} (Port {p.port})",
                                "severity": "MEDIUM" if p.port in (22, 3389, 445) else "INFO",
                                "description": p.service.product or "",
                            }
                        )

    report = bas_engine.simulate_adversary(
        target=effective_target or "target.corp",
        profile_id=req.profile_id,
        dry_run=req.dry_run,
        target_findings=target_findings,
    )

    # Store campaign in history
    _campaign_history[report.campaign_id] = report

    return report.to_dict()


@bas_router.get("/campaigns")
async def list_campaigns() -> dict[str, Any]:
    """Lists all historical adversary emulation campaigns."""
    campaigns = [
        {
            "campaign_id": c.campaign_id,
            "target": c.target,
            "actor_id": c.profile.actor_id,
            "actor_name": c.profile.name,
            "timestamp": c.timestamp,
            "total_techniques": c.total_techniques,
            "blocked": c.blocked_count,
            "detected": c.detected_count,
            "logged": c.logged_count,
            "blind_spots": c.blind_spot_count,
            "detection_score": c.detection_posture_score,
            "prevention_score": c.prevention_efficiency_score,
        }
        for c in _campaign_history.values()
    ]
    return {"total": len(campaigns), "campaigns": campaigns}


@bas_router.get("/campaign/{campaign_id}")
async def get_campaign(campaign_id: str) -> dict[str, Any]:
    """Retrieves full details of an executed adversary emulation campaign."""
    campaign = _campaign_history.get(campaign_id)
    if not campaign:
        raise HTTPException(status_code=404, detail=f"Campaign '{campaign_id}' not found.")
    return campaign.to_dict()


@bas_router.get("/campaign/{campaign_id}/sigma")
async def export_campaign_sigma(campaign_id: str) -> Response:
    """Exports consolidated YAML Sigma defense pack tailored to campaign blind spots."""
    campaign = _campaign_history.get(campaign_id)
    if not campaign:
        raise HTTPException(status_code=404, detail=f"Campaign '{campaign_id}' not found.")

    yaml_content = bas_engine.export_sigma_pack_yaml(campaign)
    return Response(
        content=yaml_content,
        media_type="application/x-yaml",
        headers={"Content-Disposition": f"attachment; filename=netspecter_sigma_{campaign_id}.yml"},
    )


@bas_router.get("/campaign/{campaign_id}/compliance")
async def get_campaign_compliance(campaign_id: str) -> dict[str, Any]:
    """Retrieves compliance readiness percentages and control failures from campaign."""
    campaign = _campaign_history.get(campaign_id)
    if not campaign:
        raise HTTPException(status_code=404, detail=f"Campaign '{campaign_id}' not found.")

    return {
        "campaign_id": campaign.campaign_id,
        "target": campaign.target,
        "summaries": [s.model_dump(mode="json") for s in campaign.compliance_summaries],
    }


@bas_router.get("/technique/{technique_id}")
async def get_technique_details(technique_id: str) -> dict[str, Any]:
    """Retrieves complete technique specifications, atomic tests, Sigma rules, and compliance mappings."""
    tech = get_technique(technique_id)
    if not tech:
        raise HTTPException(status_code=404, detail=f"Technique '{technique_id}' not found.")
    return tech.model_dump(mode="json")


@bas_router.get("/techniques")
async def list_all_catalog_techniques() -> dict[str, Any]:
    """Retrieves all techniques in the NetSpecter BAS catalog."""
    techs = get_all_techniques()
    return {
        "total": len(techs),
        "techniques": [t.model_dump(mode="json") for t in techs],
    }
