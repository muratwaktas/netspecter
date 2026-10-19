"""
NetSpecter Breach and Attack Simulation (BAS) & Adversary Emulation Module.
Provides MITRE ATT&CK Enterprise Matrix mapping, threat actor playbooks,
automated detection validation, Sigma rules generator, and compliance matrix.
"""

from __future__ import annotations

from netspecter.bas.catalog import (
    TECHNIQUE_CATALOG,
    get_all_techniques,
    get_technique,
    list_techniques_by_tactic,
)
from netspecter.bas.engine import BasEngine, bas_engine
from netspecter.bas.models import (
    AdversaryProfile,
    AtomicTest,
    CampaignReport,
    ComplianceControlRef,
    ComplianceFramework,
    ComplianceGapSummary,
    DetectionVerdict,
    MitreTactic,
    MitreTechnique,
    Platform,
    SigmaRule,
    TechniqueExecutionResult,
)
from netspecter.bas.profiles import ADVERSARY_PROFILES, get_profile, list_profiles

__all__ = [
    "MitreTactic",
    "DetectionVerdict",
    "Platform",
    "ComplianceFramework",
    "ComplianceControlRef",
    "SigmaRule",
    "AtomicTest",
    "MitreTechnique",
    "AdversaryProfile",
    "TechniqueExecutionResult",
    "ComplianceGapSummary",
    "CampaignReport",
    "TECHNIQUE_CATALOG",
    "get_technique",
    "get_all_techniques",
    "list_techniques_by_tactic",
    "ADVERSARY_PROFILES",
    "get_profile",
    "list_profiles",
    "BasEngine",
    "bas_engine",
]
