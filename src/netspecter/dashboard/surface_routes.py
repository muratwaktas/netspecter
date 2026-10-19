"""
NetSpecter Dashboard External Attack Surface Management (EASM) API Routes.
Provides REST endpoints for Certificate Transparency log discovery, BGP ASN mapping,
Subdomain Takeover verification, cyber attack graph compilation, and surface drift diffing.
"""

from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from netspecter.core.models import NetSpecterReport
from netspecter.dashboard.storage import scan_storage
from netspecter.surface.asn import AsnLookupEngine
from netspecter.surface.ct_logs import CertificateTransparencyEngine
from netspecter.surface.drift import SurfaceDriftAnalyzer
from netspecter.surface.graph import AttackGraphBuilder
from netspecter.surface.models import (
    AsnRecord,
    CertificateTransparencyRecord,
    TakeoverFinding,
    TakeoverStatus,
)
from netspecter.surface.takeover import SubdomainTakeoverDetector

logger = logging.getLogger(__name__)

surface_router = APIRouter(
    prefix="/api/surface", tags=["External Attack Surface Management (EASM)"]
)


# -----------------------------------------------------------------------------
# Request & Response Schemas
# -----------------------------------------------------------------------------


class SurfaceDiscoverRequest(BaseModel):
    """Parameters for external attack surface discovery."""

    domain: str = Field(..., description="Target apex domain (e.g. example.com)")
    ct_logs: bool = Field(default=True, description="Query Certificate Transparency (crt.sh) logs")
    asn_lookup: bool = Field(default=True, description="Resolve BGP ASN and routing origin")


class SurfaceDiscoverResponse(BaseModel):
    """Aggregated attack surface discovery results."""

    domain: str
    total_subdomains: int
    subdomains: list[str]
    asn: AsnRecord | None = None
    ct_records: list[CertificateTransparencyRecord] = Field(default_factory=list)


class SurfaceTakeoverRequest(BaseModel):
    """Parameters for subdomain takeover detection."""

    domains: list[str] = Field(..., description="List of subdomains or hostnames to audit")
    concurrency: int = Field(
        default=15, ge=1, le=50, description="Concurrent DNS/HTTP worker count"
    )


class SurfaceTakeoverResponse(BaseModel):
    """Subdomain takeover assessment findings."""

    total_audited: int
    vulnerable_count: int
    potential_count: int
    findings: list[TakeoverFinding]


class SurfaceDiffRequest(BaseModel):
    """Parameters for surface drift comparison between two scans."""

    base_scan_id: str = Field(..., description="Baseline historical scan ID or 'latest'")
    compare_scan_id: str = Field(..., description="Recent scan ID to compare against baseline")


# -----------------------------------------------------------------------------
# REST Endpoints
# -----------------------------------------------------------------------------


@surface_router.post("/discover", response_model=SurfaceDiscoverResponse)
async def discover_surface_endpoint(req: SurfaceDiscoverRequest) -> SurfaceDiscoverResponse:
    """
    Discovers exposed subdomains from Certificate Transparency (CT) logs and
    resolves BGP ASN network routing intelligence for the target domain.
    """
    clean_domain = req.domain.strip().lower()
    if "://" in clean_domain:
        clean_domain = clean_domain.split("://")[1].split("/")[0].split(":")[0]

    ct_records: list[CertificateTransparencyRecord] = []
    subdomains: list[str] = []
    asn_rec: AsnRecord | None = None

    if req.ct_logs:
        try:
            ct_engine = CertificateTransparencyEngine()
            ct_records = await ct_engine.query_domain(clean_domain)
            subdomains = ct_engine.extract_subdomains(ct_records, clean_domain)
        except Exception as exc:
            logger.warning("CT log query encountered notice: %s", exc)

    if req.asn_lookup:
        try:
            asn_engine = AsnLookupEngine()
            asn_rec = await asn_engine.lookup(clean_domain)
        except Exception as exc:
            logger.warning("ASN lookup encountered notice: %s", exc)

    return SurfaceDiscoverResponse(
        domain=clean_domain,
        total_subdomains=len(subdomains),
        subdomains=subdomains,
        asn=asn_rec,
        ct_records=ct_records[:100],  # Return up to 100 recent cert records
    )


@surface_router.post("/takeover", response_model=SurfaceTakeoverResponse)
async def audit_takeover_endpoint(req: SurfaceTakeoverRequest) -> SurfaceTakeoverResponse:
    """
    Audits candidate subdomains for dangling cloud CNAMEs (AWS S3, GitHub, Heroku, Azure, etc.)
    with zero-false-positive fingerprint verification.
    """
    if not req.domains:
        return SurfaceTakeoverResponse(
            total_audited=0,
            vulnerable_count=0,
            potential_count=0,
            findings=[],
        )

    detector = SubdomainTakeoverDetector()
    findings = await detector.scan_domains(req.domains, concurrency=req.concurrency)

    # Filter to actionable or verified findings
    vulnerable_findings = [
        f for f in findings if f.status in (TakeoverStatus.VULNERABLE, TakeoverStatus.POTENTIAL)
    ]
    vuln_cnt = sum(1 for f in findings if f.status == TakeoverStatus.VULNERABLE)
    pot_cnt = sum(1 for f in findings if f.status == TakeoverStatus.POTENTIAL)

    return SurfaceTakeoverResponse(
        total_audited=len(req.domains),
        vulnerable_count=vuln_cnt,
        potential_count=pot_cnt,
        findings=vulnerable_findings,
    )


@surface_router.get("/graph/{scan_id}")
async def get_surface_graph_endpoint(scan_id: str) -> dict[str, Any]:
    """
    Builds and returns the comprehensive Cyber Attack Graph for a completed scan,
    including crown jewel high-value targets, critical paths, and choke points.
    """
    report = await _resolve_scan_report(scan_id)
    if not report:
        raise HTTPException(status_code=404, detail=f"Scan report for '{scan_id}' not found.")

    graph = AttackGraphBuilder.build_graph(report)
    return graph.to_dict()


@surface_router.post("/diff")
async def surface_diff_endpoint(req: SurfaceDiffRequest) -> dict[str, Any]:
    """
    Compares two audit scan reports and returns the SurfaceDriftReport, identifying
    newly exposed assets, decommissioned services, and vulnerability posture drift.
    """
    base_report = await _resolve_scan_report(req.base_scan_id)
    if not base_report:
        raise HTTPException(status_code=404, detail=f"Base scan '{req.base_scan_id}' not found.")

    compare_report = await _resolve_scan_report(req.compare_scan_id)
    if not compare_report:
        raise HTTPException(
            status_code=404, detail=f"Comparison scan '{req.compare_scan_id}' not found."
        )

    analyzer = SurfaceDriftAnalyzer()
    drift = analyzer.compare_reports(base_report, compare_report)
    return drift.model_dump(mode="json")


# -----------------------------------------------------------------------------
# Internal Helpers
# -----------------------------------------------------------------------------


async def _resolve_scan_report(scan_id: str) -> NetSpecterReport | None:
    """Retrieves NetSpecterReport for given scan ID or resolves to latest completed scan."""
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
