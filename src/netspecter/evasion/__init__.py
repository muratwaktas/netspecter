"""
NetSpecter Advanced EDR/AV Defense Evasion & Adversary Emulation Suite (SpecterEvasion).
"""

from __future__ import annotations

from netspecter.evasion.amsi_etw import AmsiEtwSynthesizer
from netspecter.evasion.engine import SpecterEvasionEngine
from netspecter.evasion.injection import InjectionEngine
from netspecter.evasion.lolbas_matrix import LolbasEngine
from netspecter.evasion.models import (
    AmsiEtwBlinderRecipe,
    AmsiEtwBypassTechnique,
    EdrTelemetryAssessment,
    EdrVendor,
    EvasionSimulationReport,
    HookingType,
    InjectionRecipe,
    InjectionTechnique,
    LolbasCategory,
    LolbasVector,
    NtdllHookFinding,
    SigmaRuleEvaluation,
    SyscallArchitecture,
    SyscallMethod,
    SyscallStubDefinition,
    UnhookingPlan,
    UnhookingTechnique,
)
from netspecter.evasion.remediation_synthesizer import EvasionRemediationSynthesizer
from netspecter.evasion.sigma_mutator import SigmaMutatorEngine
from netspecter.evasion.soc_telemetry import EdrTelemetryEvaluator
from netspecter.evasion.syscalls import SyscallEngine
from netspecter.evasion.unhooking import UnhookingEngine

__all__ = [
    "AmsiEtwBlinderRecipe",
    "AmsiEtwBypassTechnique",
    "AmsiEtwSynthesizer",
    "EdrTelemetryAssessment",
    "EdrTelemetryEvaluator",
    "EdrVendor",
    "EvasionRemediationSynthesizer",
    "EvasionSimulationReport",
    "HookingType",
    "InjectionEngine",
    "InjectionRecipe",
    "InjectionTechnique",
    "LolbasCategory",
    "LolbasEngine",
    "LolbasVector",
    "NtdllHookFinding",
    "SigmaMutatorEngine",
    "SigmaRuleEvaluation",
    "SpecterEvasionEngine",
    "SyscallArchitecture",
    "SyscallEngine",
    "SyscallMethod",
    "SyscallStubDefinition",
    "UnhookingEngine",
    "UnhookingPlan",
    "UnhookingTechnique",
]
