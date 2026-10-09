"""
NetSpecter Asynchronous TLS/SSL & Cryptographic Audit Engine.
Orchestrates protocol version probing, cipher suite strength evaluation,
X.509 certificate validation, and automated SSL Labs-style letter grading (A+ to F).
"""

from __future__ import annotations

import logging
import time
from urllib.parse import urlparse

from netspecter.core.models import RiskSeverity
from netspecter.crypto.certificates import TlsCertificateAuditor
from netspecter.crypto.ciphers import TlsCipherClassifier
from netspecter.crypto.models import (
    CipherSuiteStrength,
    TlsAuditReport,
    TlsCertificateDetails,
    TlsCipherFinding,
    TlsFinding,
    TlsProtocolVersion,
)
from netspecter.crypto.protocols import TlsProtocolProber

logger = logging.getLogger("netspecter.crypto.engine")


class AsyncTlsAuditor:
    """Enterprise-grade TLS protocol suite, cipher strength, and certificate auditor."""

    def __init__(
        self,
        protocol_prober: TlsProtocolProber | None = None,
        cert_auditor: TlsCertificateAuditor | None = None,
        timeout: float = 4.0,
    ) -> None:
        self.protocol_prober = protocol_prober or TlsProtocolProber(timeout=timeout)
        self.cert_auditor = cert_auditor or TlsCertificateAuditor(timeout=timeout)
        self.timeout = timeout

    @staticmethod
    def _parse_target(target: str) -> tuple[str, int]:
        """
        Normalize target into (host, port).
        Examples:
            'example.com' -> ('example.com', 443)
            'https://example.com:8443/api' -> ('example.com', 8443)
            '192.168.1.1:443' -> ('192.168.1.1', 443)
        """
        clean = target.strip()
        if clean.startswith(("http://", "https://")):
            parsed = urlparse(clean)
            host = parsed.hostname or clean
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
            return host, port

        if ":" in clean and not clean.endswith("]"):  # Not IPv6 literal without port
            parts = clean.split(":")
            host = parts[0]
            try:
                port = int(parts[1])
                return host, port
            except ValueError:
                return host, 443

        return clean, 443

    @staticmethod
    def calculate_grade(
        supported_protocols: list[TlsProtocolVersion],
        deprecated_protocols: list[TlsProtocolVersion],
        ciphers: list[TlsCipherFinding],
        certificate: TlsCertificateDetails | None,
        findings: list[TlsFinding],
    ) -> str:
        """
        Compute standardized cryptographic posture grade (A+, A, B, C, D, F).
        """
        # Grade F: Any critical vulnerability (expired cert, broken cipher, etc.)
        if any(f.severity == RiskSeverity.CRITICAL for f in findings):
            return "F"

        # Insecure ciphers (RC4, 3DES, NULL) or self-signed cert -> F or D
        if any(c.strength == CipherSuiteStrength.INSECURE for c in ciphers):
            return "F"

        if certificate and (certificate.is_self_signed or not certificate.hostname_matches):
            return "D"

        # Deprecated protocols (TLS 1.0 or TLS 1.1) supported -> C
        if deprecated_protocols or TlsProtocolVersion.TLS1_0 in supported_protocols:
            return "C"

        # Zero Forward Secrecy or weak ciphers -> B
        has_pfs = any(c.forward_secrecy for c in ciphers) if ciphers else False
        has_weak = any(c.strength == CipherSuiteStrength.WEAK for c in ciphers)
        if not has_pfs or has_weak:
            return "B"

        # Grade A+: Supports modern TLS 1.3, no deprecated protocols, all ciphers secure, cert valid > 30 days
        if (
            TlsProtocolVersion.TLS1_3 in supported_protocols
            and not deprecated_protocols
            and all(c.forward_secrecy for c in ciphers)
            and certificate
            and certificate.days_remaining > 30
        ):
            return "A+"

        return "A"

    async def audit(self, target: str, port_override: int | None = None) -> TlsAuditReport:
        """
        Execute comprehensive TLS/SSL security assessment against target host and port.
        """
        start_time = time.perf_counter()
        host, default_port = self._parse_target(target)
        port = port_override or default_port

        all_findings: list[TlsFinding] = []

        # 1. Probe TLS Protocol Versions & Ciphers
        logger.info("Probing TLS protocol suite for %s:%d...", host, port)
        supported_protocols, ciphers, proto_findings = await self.protocol_prober.probe_protocols(
            host, port
        )
        all_findings.extend(proto_findings)

        deprecated_protocols: list[TlsProtocolVersion] = [
            p
            for p in supported_protocols
            if p in (TlsProtocolVersion.TLS1_0, TlsProtocolVersion.TLS1_1)
        ]

        # 2. Cipher Suite Vulnerability Heuristics (SWEET32, BEAST, PFS)
        cipher_findings = TlsCipherClassifier.evaluate_vulnerabilities(ciphers, f"{host}:{port}")
        all_findings.extend(cipher_findings)

        # 3. Retrieve and Audit X.509 Certificate
        logger.info("Fetching and auditing X.509 certificate for %s:%d...", host, port)
        cert_details: TlsCertificateDetails | None = None
        der_bytes = await self.cert_auditor.fetch_certificate(host, port)
        if der_bytes:
            cert_details, cert_findings = self.cert_auditor.audit_certificate(der_bytes, host)
            all_findings.extend(cert_findings)

        # 4. Calculate Letter Grade
        grade = self.calculate_grade(
            supported_protocols, deprecated_protocols, ciphers, cert_details, all_findings
        )

        elapsed = time.perf_counter() - start_time

        return TlsAuditReport(
            host=host,
            port=port,
            supported_protocols=supported_protocols,
            deprecated_protocols=deprecated_protocols,
            ciphers=ciphers,
            certificate=cert_details,
            overall_grade=grade,
            findings=all_findings,
            duration_seconds=round(elapsed, 2),
        )
