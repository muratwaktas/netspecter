"""
NetSpecter Active Web Injection & Vulnerability Fuzzer Module.
Automates non-destructive detection of SQLi, Reflected XSS, LFI, and Open Redirects.
"""

from netspecter.fuzzer.engine import AsyncFuzzEngine
from netspecter.fuzzer.intruder import (
    IntruderAttackMode,
    IntruderConfig,
    IntruderEngine,
    IntruderJobStatus,
    IntruderJobSummary,
    IntruderResult,
)
from netspecter.fuzzer.models import (
    FuzzReport,
    InjectionTarget,
    InjectionType,
    VulnerabilityProof,
)

__all__ = [
    "AsyncFuzzEngine",
    "FuzzReport",
    "InjectionTarget",
    "InjectionType",
    "VulnerabilityProof",
    "IntruderEngine",
    "IntruderConfig",
    "IntruderAttackMode",
    "IntruderResult",
    "IntruderJobStatus",
    "IntruderJobSummary",
]
