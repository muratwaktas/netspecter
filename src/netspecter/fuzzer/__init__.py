"""
NetSpecter Active Web Injection & Vulnerability Fuzzer Module.
Automates non-destructive detection of SQLi, Reflected XSS, LFI, and Open Redirects.
"""

from netspecter.fuzzer.engine import AsyncFuzzEngine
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
]
