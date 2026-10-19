"""
NetSpecter Autonomous Remediation & Patch Synthesizer API Routes.
Provides REST endpoints for retrieving synthesized remediation bundles, machine-executable
bash scripts, hardened web server configs, and automated Ansible playbooks for past or active scans.
"""

from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field

from netspecter.core.models import NetSpecterReport, RiskSeverity, WebFinding
from netspecter.dashboard.storage import scan_storage
from netspecter.remediation.engine import AutonomousRemediationEngine

logger = logging.getLogger(__name__)

remediation_router = APIRouter(prefix="/api/remediation", tags=["Remediation & Patch Synthesizer"])


# -----------------------------------------------------------------------------
# Request & Response Models
# -----------------------------------------------------------------------------


class GenerateRemediationRequest(BaseModel):
    """Parameters for on-the-fly remediation patch synthesis."""

    target: str = Field(..., description="Target host, IP, or network scope.")
    findings: list[dict[str, Any]] = Field(
        default_factory=list,
        description="List of security finding objects or dictionaries.",
    )
    cves: list[str] = Field(
        default_factory=list,
        description="Direct list of CVE identifiers to synthesize patches for.",
    )
    include_playbook: bool = Field(
        default=True,
        description="Whether to generate unified Ansible playbook.",
    )


class ExportRemediationRequest(BaseModel):
    """Parameters for exporting remediation bundle to disk."""

    scan_id: str = Field(..., description="Scan ID or 'latest'.")
    output_dir: str | None = Field(
        default=None,
        description="Destination directory. Defaults to ./remediations_{target}.",
    )


# -----------------------------------------------------------------------------
# Endpoints
# -----------------------------------------------------------------------------


@remediation_router.get("/bundle/{scan_id}")
async def get_remediation_bundle(
    scan_id: str,
    output_dir: str | None = Query(default=None, description="Optional path to write patch files"),
) -> dict[str, Any]:
    """
    Retrieves or synthesizes the full RemediationBundle (patches, configs, and Ansible playbook)
    for a completed assessment scan.
    """
    report = await _resolve_scan_report(scan_id)
    if not report:
        raise HTTPException(status_code=404, detail=f"Scan report for '{scan_id}' not found.")

    findings = list(report.all_findings) if report.all_findings else list(report.web_findings)
    bundle = AutonomousRemediationEngine.synthesize_patches(
        findings=findings,
        target=report.target,
        output_dir=output_dir,
    )
    return bundle.model_dump(mode="json")


@remediation_router.post("/generate")
async def generate_custom_remediation(
    req: GenerateRemediationRequest,
) -> dict[str, Any]:
    """
    Dynamically synthesizes remediation patches and an Ansible playbook from an ad-hoc
    payload of security findings or CVE identifiers.
    """
    findings: list[WebFinding] = []

    # Parse finding dictionaries
    for rf in req.findings:
        try:
            findings.append(WebFinding.model_validate(rf))
        except Exception:
            findings.append(
                WebFinding(
                    id=str(rf.get("id") or "find-adhoc"),
                    title=str(rf.get("title") or "Ad-Hoc Finding"),
                    severity=RiskSeverity(rf.get("severity", "medium").lower())
                    if rf.get("severity") in [s.value for s in RiskSeverity]
                    else RiskSeverity.MEDIUM,
                    endpoint=str(rf.get("endpoint") or req.target),
                    cve_id=rf.get("cve_id") or rf.get("cve"),
                )
            )

    # Append direct CVEs
    for idx, c in enumerate(req.cves):
        findings.append(
            WebFinding(
                id=f"cve-adhoc-{idx}",
                title=f"Ad-Hoc CVE Target ({c})",
                severity=RiskSeverity.HIGH,
                endpoint=req.target,
                cve_id=c,
            )
        )

    # If empty, generate baseline hardening rules
    if not findings:
        findings = [
            WebFinding(
                id="sec-headers-baseline",
                title="Missing HTTP Security Headers and CSP Policy",
                severity=RiskSeverity.LOW,
                endpoint=req.target,
            ),
            WebFinding(
                id="backup-exposure-baseline",
                title="Potential Sensitive Dotfiles and Backup Archive Exposure",
                severity=RiskSeverity.MEDIUM,
                endpoint=req.target,
            ),
        ]

    bundle = AutonomousRemediationEngine.synthesize_patches(
        findings=findings,
        target=req.target,
    )

    if not req.include_playbook:
        bundle.ansible_playbook = None

    return bundle.model_dump(mode="json")


@remediation_router.get("/patch/{scan_id}/{patch_id}")
async def get_specific_patch(
    scan_id: str,
    patch_id: str,
) -> dict[str, Any]:
    """Retrieves an individual remediation patch by its ID from a scan's synthesized bundle."""
    report = await _resolve_scan_report(scan_id)
    if not report:
        raise HTTPException(status_code=404, detail=f"Scan report for '{scan_id}' not found.")

    findings = list(report.all_findings) if report.all_findings else list(report.web_findings)
    bundle = AutonomousRemediationEngine.synthesize_patches(
        findings=findings,
        target=report.target,
    )

    for patch in bundle.patches:
        if patch.patch_id == patch_id or patch.file_name == patch_id or patch.cve_id == patch_id:
            return patch.model_dump(mode="json")

    raise HTTPException(
        status_code=404, detail=f"Patch '{patch_id}' not found in scan '{scan_id}'."
    )


@remediation_router.post("/export")
async def export_remediation_bundle_files(
    req: ExportRemediationRequest,
) -> dict[str, Any]:
    """Exports all remediation patches and Ansible playbooks for a scan to disk."""
    report = await _resolve_scan_report(req.scan_id)
    if not report:
        raise HTTPException(status_code=404, detail=f"Scan report for '{req.scan_id}' not found.")

    findings = list(report.all_findings) if report.all_findings else list(report.web_findings)
    target = report.target or "target"
    out_dir = req.output_dir or f"./remediations_{target.replace(':', '_').replace('/', '_')}"

    bundle = AutonomousRemediationEngine.synthesize_patches(
        findings=findings,
        target=target,
        output_dir=out_dir,
    )

    written_files = AutonomousRemediationEngine.export_bundle(bundle, out_dir)
    return {
        "status": "success",
        "target": target,
        "total_patches": bundle.total_patches,
        "output_directory": out_dir,
        "written_files": written_files,
    }


# -----------------------------------------------------------------------------
# Internal Helpers
# -----------------------------------------------------------------------------


async def _resolve_scan_report(scan_id: str) -> NetSpecterReport | None:
    """Retrieves NetSpecterReport for given scan ID or fallback to latest completed scan."""
    resolved_id = scan_id
    if resolved_id == "latest":
        scans = await scan_storage.list_scans()
        if not scans:
            return None
        resolved_id = scans[0].id or scans[0].scan_id or ""

    detail = await scan_storage.get_scan(resolved_id)
    if not detail or not detail.report_data:
        return None

    try:
        return NetSpecterReport.model_validate(detail.report_data)
    except Exception:
        return None
