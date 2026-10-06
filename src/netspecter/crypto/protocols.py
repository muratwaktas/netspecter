"""
NetSpecter TLS Protocol Suite & Version Prober.
Discovers supported SSL/TLS protocol versions (TLS 1.0, 1.1, 1.2, 1.3) on target endpoints,
flags deprecated versions violating RFC 8996 and PCI-DSS compliance, and extracts
the preferred negotiated cipher suite per protocol.
"""

from __future__ import annotations

import asyncio
import logging
import socket
import ssl

from netspecter.core.models import RiskSeverity
from netspecter.crypto.ciphers import TlsCipherClassifier
from netspecter.crypto.models import (
    TlsCipherFinding,
    TlsFinding,
    TlsFindingType,
    TlsProtocolVersion,
)

logger = logging.getLogger("netspecter.crypto.protocols")

# Protocol version mappings to standard ssl.TLSVersion
PROTOCOL_MAP: list[tuple[TlsProtocolVersion, ssl.TLSVersion, bool]] = [
    (TlsProtocolVersion.TLS1_0, ssl.TLSVersion.TLSv1, True),  # Deprecated (RFC 8996)
    (TlsProtocolVersion.TLS1_1, ssl.TLSVersion.TLSv1_1, True),  # Deprecated (RFC 8996)
    (TlsProtocolVersion.TLS1_2, ssl.TLSVersion.TLSv1_2, False),  # Modern standard
    (TlsProtocolVersion.TLS1_3, ssl.TLSVersion.TLSv1_3, False),  # Hardened standard
]


class TlsProtocolProber:
    """Probes candidate SSL/TLS protocols and verifies deprecation compliance."""

    def __init__(self, timeout: float = 4.0) -> None:
        self.timeout = timeout

    def _sync_probe_version(
        self, host: str, port: int, proto_ver: ssl.TLSVersion
    ) -> tuple[bool, str | None, int | None]:
        """
        Synchronous single-protocol probe using isolated ssl.SSLContext.
        Returns: (success, cipher_name, bit_length).
        """
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        try:
            ctx.minimum_version = proto_ver
            ctx.maximum_version = proto_ver
        except (ValueError, AttributeError):
            # OS / OpenSSL installation does not support this version
            return False, None, None

        try:
            with socket.create_connection((host, port), timeout=self.timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    cipher_info = ssock.cipher()
                    cipher_name = cipher_info[0] if cipher_info else None
                    cipher_bits = cipher_info[2] if cipher_info and len(cipher_info) > 2 else 256
                    return True, cipher_name, cipher_bits
        except Exception as e:
            logger.debug("TLS probe %s failed for %s:%d: %s", proto_ver.name, host, port, e)
            return False, None, None

    async def probe_protocols(
        self, host: str, port: int = 443
    ) -> tuple[list[TlsProtocolVersion], list[TlsCipherFinding], list[TlsFinding]]:
        """
        Probe all candidate TLS versions against the target host:port.

        Returns:
            tuple[supported_versions, ciphers_discovered, security_findings]
        """
        supported_versions: list[TlsProtocolVersion] = []
        ciphers: list[TlsCipherFinding] = []
        findings: list[TlsFinding] = []

        for proto_enum, ssl_ver, is_deprecated in PROTOCOL_MAP:
            success, cipher_name, _ = await asyncio.to_thread(
                self._sync_probe_version, host, port, ssl_ver
            )

            if success:
                supported_versions.append(proto_enum)
                if cipher_name:
                    ciphers.append(TlsCipherClassifier.parse_cipher_suite(cipher_name, proto_enum))

                if is_deprecated:
                    findings.append(
                        TlsFinding(
                            finding_type=TlsFindingType.DEPRECATED_PROTOCOL,
                            title=f"Deprecated Protocol Enabled: {proto_enum.value}",
                            severity=RiskSeverity.HIGH,
                            target=f"{host}:{port}",
                            description=(
                                f"The server accepts connections using {proto_enum.value}. Both TLS 1.0 and TLS 1.1 "
                                "were formally deprecated by the IETF in RFC 8996 and are prohibited by PCI-DSS v3.2+ "
                                "due to fundamental cryptographic design flaws (CBC IV attacks, lack of modern AEAD)."
                            ),
                            evidence=f"Successfully negotiated {proto_enum.value} handshake on {host}:{port}",
                            remediation=f"Disable {proto_enum.value} in web server TLS settings. Mandate TLS 1.2 and TLS 1.3.",
                            cwe_id="CWE-326",
                        )
                    )

        return supported_versions, ciphers, findings
