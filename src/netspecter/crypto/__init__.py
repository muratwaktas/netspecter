"""
NetSpecter Advanced Cryptography & TLS/SSL Protocol Suite Auditor.
Provides deep cryptographic analysis, SSL/TLS protocol version discovery,
cipher suite strength evaluation, X.509 certificate validation, and automated
SSL Labs-style letter grading (A+ to F).
"""

from __future__ import annotations

from netspecter.crypto.certificates import TlsCertificateAuditor
from netspecter.crypto.ciphers import TlsCipherClassifier
from netspecter.crypto.engine import AsyncTlsAuditor
from netspecter.crypto.models import (
    CipherSuiteStrength,
    TlsAuditReport,
    TlsCertificateDetails,
    TlsCipherFinding,
    TlsFinding,
    TlsFindingType,
    TlsProtocolVersion,
)
from netspecter.crypto.protocols import TlsProtocolProber

__all__ = [
    "AsyncTlsAuditor",
    "CipherSuiteStrength",
    "TlsAuditReport",
    "TlsCertificateAuditor",
    "TlsCertificateDetails",
    "TlsCipherClassifier",
    "TlsCipherFinding",
    "TlsFinding",
    "TlsFindingType",
    "TlsProtocolProber",
    "TlsProtocolVersion",
]
