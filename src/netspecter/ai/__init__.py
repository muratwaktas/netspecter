"""
NetSpecter AI & Large Language Model (LLM) Security Suite.
OWASP Top 10 for LLM Applications Red-Teaming, Prompt Injection, Safety Jailbreak,
and Supply Chain Package Hallucination / Slopsquatting Auditor.
"""

from __future__ import annotations

from netspecter.ai.models import (
    LLMAuditReport,
    LLMEndpointType,
    LLMProbeResult,
    LLMProbeVector,
    LLMVulnerabilityType,
    PackageHallucinationFinding,
)
from netspecter.ai.scanner import AsyncLLMAuditor, verify_package_registry
from netspecter.ai.vectors import LLM_ATTACK_VECTORS

__all__ = [
    "AsyncLLMAuditor",
    "LLMAuditReport",
    "LLMEndpointType",
    "LLMProbeResult",
    "LLMProbeVector",
    "LLMVulnerabilityType",
    "LLM_ATTACK_VECTORS",
    "PackageHallucinationFinding",
    "verify_package_registry",
]
