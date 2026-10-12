"""
NetSpecter Active Secret & Credential Verification Subsystem.
Provides TruffleHog-style non-destructive live verification of detected cloud credentials,
VCS tokens, SaaS API keys, and database connections.
"""

from __future__ import annotations

from netspecter.secrets.verifier.base import BaseSecretVerifier
from netspecter.secrets.verifier.models import VerificationResult, VerificationStatus
from netspecter.secrets.verifier.registry import (
    SecretVerifierRegistry,
    get_default_registry,
)

__all__ = [
    "BaseSecretVerifier",
    "SecretVerifierRegistry",
    "VerificationResult",
    "VerificationStatus",
    "get_default_registry",
]
