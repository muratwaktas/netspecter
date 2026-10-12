"""
NetSpecter Secret & Credential Leak Hunter Module.
Audits web pages, scripts, API responses, and local files for exposed
cloud keys, private certificates, SaaS tokens, database URIs, and PII.
"""

from netspecter.secrets.engine import AsyncSecretScanner
from netspecter.secrets.entropy import (
    calculate_shannon_entropy,
    is_high_entropy,
    luhn_checksum,
    mask_secret,
)
from netspecter.secrets.models import (
    SecretCategory,
    SecretFinding,
    SecretScanReport,
)
from netspecter.secrets.signatures import SECRET_RULES, SecretRule
from netspecter.secrets.verifier import (
    BaseSecretVerifier,
    SecretVerifierRegistry,
    VerificationResult,
    VerificationStatus,
    get_default_registry,
)

__all__ = [
    "AsyncSecretScanner",
    "BaseSecretVerifier",
    "SECRET_RULES",
    "SecretCategory",
    "SecretFinding",
    "SecretRule",
    "SecretScanReport",
    "SecretVerifierRegistry",
    "VerificationResult",
    "VerificationStatus",
    "calculate_shannon_entropy",
    "get_default_registry",
    "is_high_entropy",
    "luhn_checksum",
    "mask_secret",
]
