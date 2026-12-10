"""
NetSpecter SOC Dashboard REST API Routes: Advanced EDR/AV Defense Evasion Suite (SpecterEvasion).
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Query
from pydantic import BaseModel, Field

from netspecter.evasion.engine import SpecterEvasionEngine
from netspecter.evasion.models import EdrVendor, EvasionSimulationReport

router = APIRouter(prefix="/api/evasion", tags=["Defense Evasion & EDR Telemetry"])

# In-memory cached report for quick SOC dashboard visualization
_CACHED_EVASION_REPORT: EvasionSimulationReport | None = None


class EvasionAssessRequest(BaseModel):
    """Payload to trigger a customized EDR/AV defense evasion simulation."""

    hostname: str = Field(default="CORP-WKS-01", description="Target workstation hostname")
    edr_vendor: str = Field(
        default="mde", description="Target EDR: mde, crowdstrike, sentinelone, generic"
    )
    simulate_hooks: bool = Field(
        default=True, description="Whether to simulate active userland EDR hooks"
    )
    test_lolbas_count: int = Field(
        default=15, ge=1, le=50, description="Number of LOLBAS vectors to evaluate"
    )


@router.get("/status")
async def get_evasion_status() -> dict[str, Any]:
    """Returns status and capability matrix of the SpecterEvasion engine."""
    return {
        "status": "operational",
        "engine": "SpecterEvasion Enterprise Adversary Emulation",
        "capabilities": [
            "Hell's Gate / Halo's Gate Dynamic SSN Resolution",
            "Indirect Syscall Trampolines (RIP Call Stack Evasion)",
            "In-Memory NTDLL Unhooking (Disk, KnownDlls, Perun's Fart)",
            "AmsiScanBuffer & DR0 Hardware Breakpoint Bypass",
            "EtwEventWrite Userland Telemetry Suppression",
            "Early Bird APC & Module Stomping Injection",
            "100+ Living-off-the-Land Binaries (LOLBAS) Attack Matrix",
            "Sigma Rule Token & Obfuscation Mutation Engine",
            "Multi-Vendor EDR Telemetry Visibility Modeling (MDE, CrowdStrike, SentinelOne)",
        ],
        "cached_report_available": _CACHED_EVASION_REPORT is not None,
    }


@router.get("/report")
async def get_evasion_report() -> dict[str, Any]:
    """Retrieves current or cached EDR evasion report."""
    global _CACHED_EVASION_REPORT
    if _CACHED_EVASION_REPORT is None:
        engine = SpecterEvasionEngine()
        _CACHED_EVASION_REPORT = engine.run_full_assessment()

    return _CACHED_EVASION_REPORT.model_dump(mode="json")


@router.post("/assess")
async def run_evasion_assessment(req: EvasionAssessRequest) -> dict[str, Any]:
    """Executes fresh defense evasion simulation with user parameters."""
    global _CACHED_EVASION_REPORT
    vendor_map = {
        "mde": EdrVendor.MICROSOFT_DEFENDER_FOR_ENDPOINT,
        "crowdstrike": EdrVendor.CROWDSTRIKE_FALCON,
        "sentinelone": EdrVendor.SENTINELONE_SINGULARITY,
        "generic": EdrVendor.GENERIC_AV,
    }
    selected_edr = vendor_map.get(req.edr_vendor.lower(), EdrVendor.MICROSOFT_DEFENDER_FOR_ENDPOINT)

    engine = SpecterEvasionEngine(
        target_hostname=req.hostname,
        active_edr=selected_edr,
    )
    report = engine.run_full_assessment(
        simulate_hooks=req.simulate_hooks,
        test_lolbas_count=req.test_lolbas_count,
    )
    _CACHED_EVASION_REPORT = report
    return report.model_dump(mode="json")


@router.get("/syscalls")
async def list_syscall_stubs() -> list[dict[str, Any]]:
    """Returns all synthesized direct and indirect syscall stubs with SSNs and shellcode."""
    engine = SpecterEvasionEngine()
    stubs, _ = engine.syscall_engine.synthesize_suite(simulate_hooks=True)
    return [s.model_dump(mode="json") for s in stubs]


@router.get("/unhooking-plans")
async def get_unhooking_plans() -> list[dict[str, Any]]:
    """Retrieves in-memory NTDLL hook purge plans (Disk, KnownDlls, Perun's Fart)."""
    engine = SpecterEvasionEngine()
    plans = engine.unhooking_engine.generate_all_plans()
    return [p.model_dump(mode="json") for p in plans]


@router.get("/amsi-etw")
async def get_amsi_etw_recipes() -> list[dict[str, Any]]:
    """Retrieves AMSI buffer patches, DR0 hardware breakpoints, and ETW suppression recipes."""
    engine = SpecterEvasionEngine()
    recipes = engine.amsi_etw_engine.generate_all_recipes()
    return [r.model_dump(mode="json") for r in recipes]


@router.get("/lolbas")
async def list_lolbas_vectors(
    category: str | None = Query(
        None, description="Filter category: download, execute, uac, credential"
    ),
    applocker_bypass_only: bool = Query(
        False, description="Filter only binaries evading AppLocker"
    ),
) -> list[dict[str, Any]]:
    """Returns Living-off-the-Land Microsoft binaries and attack commands."""
    engine = SpecterEvasionEngine()
    vectors = engine.lolbas_engine.get_all_vectors()

    if category:
        cat_lower = category.lower()
        vectors = [v for v in vectors if cat_lower in v.category.value.lower()]
    if applocker_bypass_only:
        vectors = [v for v in vectors if v.evades_applocker]

    return [v.model_dump(mode="json") for v in vectors]


@router.get("/edr-matrix")
async def get_edr_matrix() -> list[dict[str, Any]]:
    """Returns comparative visibility and evasion scores for major EDR vendors."""
    engine = SpecterEvasionEngine()
    matrix = engine.telemetry_evaluator.evaluate_all()
    return [m.model_dump(mode="json") for m in matrix]


@router.get("/hardening")
async def get_hardening_playbooks() -> dict[str, str]:
    """Generates hardened Defender ASR PowerShell scripts, Sysmon XML, and WDAC policies."""
    engine = SpecterEvasionEngine()
    return engine.remediation_synthesizer.generate_all_playbooks()
