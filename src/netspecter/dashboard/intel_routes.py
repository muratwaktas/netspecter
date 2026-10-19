"""
NetSpecter FastAPI Routes: Threat Intelligence, Brand Protection & Dark Web Breach Suite.
"""

from __future__ import annotations

from typing import Any, Optional
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from netspecter.intel.breach import BreachIntelligenceEngine
from netspecter.intel.models import (
    EmailBreachResult,
    KAnonymityPasswordResult,
    RansomwareCampaign,
    ThreatIntelCorrelation,
    TyposquatReport,
)
from netspecter.intel.ransomware import RANSOMWARE_CAMPAIGNS, RansomwareThreatEngine
from netspecter.intel.typosquat import TyposquatEngine

router = APIRouter(prefix="/api/intel", tags=["Threat Intelligence & Brand Exposure"])


class TyposquatRequest(BaseModel):
    domain: str = Field(..., description="Target domain to audit (e.g. company.com)")
    max_candidates: int = Field(50, ge=5, le=200, description="Max permutation limit")


class BreachRequest(BaseModel):
    query: str = Field(..., description="Email or domain to search")
    password: Optional[str] = Field(None, description="Password to test via zero-knowledge k-anonymity")


class RansomwareCorrelateRequest(BaseModel):
    target: str = Field("Target Host", description="Target identifier")
    cve_ids: list[str] = Field(default_factory=list, description="List of CVE IDs identified on the target")


@router.post("/typosquat", response_model=TyposquatReport)
async def audit_typosquatting(payload: TyposquatRequest) -> TyposquatReport:
    """Discovers typosquatting permutations, homoglyphs, and checks live registration status."""
    if not payload.domain or "." not in payload.domain:
        raise HTTPException(status_code=400, detail="Invalid domain specified. Must contain a valid TLD.")

    engine = TyposquatEngine(timeout=3.0)
    report = await engine.audit_domain(payload.domain, max_candidates=payload.max_candidates)
    return report


@router.post("/breach")
async def check_breach(payload: BreachRequest) -> Any:
    """Searches historical dark web breaches or verifies credentials with k-anonymity."""
    engine = BreachIntelligenceEngine()

    if payload.password:
        return await engine.verify_password_k_anonymity(payload.password)

    if not payload.query:
        raise HTTPException(status_code=400, detail="Query string (email or domain) is required.")

    return engine.search_breaches(payload.query)


@router.get("/actors", response_model=list[RansomwareCampaign])
async def list_ransomware_actors() -> list[RansomwareCampaign]:
    """Retrieves all tracked ransomware cartels, primary TTPs, and weaponized CVE matrices."""
    return RANSOMWARE_CAMPAIGNS


@router.post("/correlate", response_model=ThreatIntelCorrelation)
async def correlate_threat_actors(payload: RansomwareCorrelateRequest) -> ThreatIntelCorrelation:
    """Correlates target CVE vulnerabilities with active global Ransomware cartels."""
    engine = RansomwareThreatEngine()
    return engine.correlate_target_cves(
        target=payload.target,
        detected_cve_ids=payload.cve_ids,
    )
