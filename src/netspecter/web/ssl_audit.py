"""
NetSpecter TLS/SSL Certificate & Encryption Auditor.
Extracts certificate parameters, verifies expiration, checks for self-signed certificates,
and audits cipher suites using cryptography and ssl.
"""

from __future__ import annotations

import asyncio
import socket
import ssl
from datetime import UTC, datetime
from urllib.parse import urlparse

from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.x509.oid import ExtensionOID, NameOID

from netspecter.core.models import RiskSeverity, TlsCertificateInfo, WebFinding


def extract_cert_info(cert_der: bytes, hostname: str) -> TlsCertificateInfo:
    """Parses binary DER certificate into strongly-typed TlsCertificateInfo."""
    cert = x509.load_der_x509_certificate(cert_der, default_backend())
    now = datetime.now(UTC)

    valid_from = cert.not_valid_before_utc
    valid_to = cert.not_valid_after_utc
    days_left = (valid_to - now).days
    is_expired = now > valid_to

    # Subject CN
    subject_cn = None
    for attr in cert.subject:
        if attr.oid == x509.NameOID.COMMON_NAME:
            subject_cn = str(attr.value)
            break

    # Issuer
    issuer = None
    for attr in cert.issuer:
        if attr.oid == NameOID.COMMON_NAME:
            issuer = str(attr.value)
            break
    if not issuer and cert.issuer:
        issuer = str(cert.issuer.rfc4514_string())

    # Subject Alternative Names (SAN)
    san_list: list[str] = []
    try:
        ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        for name in ext.value:  # type: ignore
            san_list.append(str(name.value))
    except Exception:
        pass

    # Self-signed detection: subject matches issuer
    self_signed = cert.subject == cert.issuer

    issues: list[str] = []
    grade = "A"

    if is_expired:
        issues.append("Certificate is EXPIRED")
        grade = "F"
    elif days_left < 15:
        issues.append(f"Certificate expires soon ({days_left} days remaining)")
        grade = "C"

    if self_signed:
        issues.append("Certificate is SELF-SIGNED (not trusted by public root CAs)")
        if grade != "F":
            grade = "D"

    # Hostname mismatch check
    all_names = set(san_list)
    if subject_cn:
        all_names.add(subject_cn)

    # Simplified hostname validation (support wildcard *.domain.com)
    matched = False
    for n in all_names:
        if n == hostname:
            matched = True
            break
        if n.startswith("*.") and hostname.endswith(n[1:]):
            matched = True
            break

    if not matched and all_names and not hostname.replace(".", "").isdigit():
        issues.append(
            f"Hostname mismatch: '{hostname}' not in certificate SANs ({', '.join(san_list[:3])})"
        )
        grade = "F"

    return TlsCertificateInfo(
        subject_cn=subject_cn,
        subject_alt_names=san_list,
        issuer=issuer,
        valid_from=valid_from,
        valid_to=valid_to,
        days_left=days_left,
        is_expired=is_expired,
        self_signed=self_signed,
        grade=grade,
        issues=issues,
    )


async def audit_tls_certificate(
    target_url: str, timeout: float = 3.0
) -> tuple[TlsCertificateInfo | None, list[WebFinding]]:
    """
    Connects to the HTTPS target and audits TLS certificate attributes.
    Returns (TlsCertificateInfo, list of findings).
    """
    parsed = urlparse(target_url if "://" in target_url else f"https://{target_url}")
    hostname = parsed.hostname or target_url
    if not hostname:
        return None, []

    # Default to standard HTTPS port 443 if not explicitly specified
    port = parsed.port or 443

    findings: list[WebFinding] = []

    def _sync_tls_handshake():
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                der_cert = ssock.getpeercert(binary_form=True)
                cipher = ssock.cipher()
                tls_version = ssock.version()
                return der_cert, cipher, tls_version

    loop = asyncio.get_running_loop()
    try:
        der_cert, cipher, tls_version = await loop.run_in_executor(None, _sync_tls_handshake)
        if not der_cert:
            return None, []

        info = extract_cert_info(der_cert, hostname)
        info.version = tls_version
        info.cipher_suite = cipher[0] if cipher else None

        # Check for expired or self-signed cert findings
        if info.is_expired:
            findings.append(
                WebFinding(
                    category="Cryptography & TLS",
                    title="Expired SSL/TLS Certificate",
                    severity=RiskSeverity.HIGH,
                    endpoint=f"https://{hostname}:{port}",
                    description=f"The SSL/TLS certificate expired on {info.valid_to}. Browsers will block access with security warnings.",
                    evidence=f"Valid To: {info.valid_to}",
                    remediation="Renew and install a valid certificate immediately via Let's Encrypt or an authorized CA.",
                    owasp_tag="A02:2021-Cryptographic Failures",
                    cwe_id="CWE-295",
                )
            )

        if info.self_signed:
            findings.append(
                WebFinding(
                    category="Cryptography & TLS",
                    title="Self-Signed SSL/TLS Certificate Detected",
                    severity=RiskSeverity.MEDIUM,
                    endpoint=f"https://{hostname}:{port}",
                    description="The server uses a self-signed certificate, which enables potential adversary-in-the-middle (AITM) attacks.",
                    evidence=f"Issuer: {info.issuer}",
                    remediation="Replace self-signed certificates in production with a certificate from a trusted public Certificate Authority.",
                    owasp_tag="A02:2021-Cryptographic Failures",
                    cwe_id="CWE-295",
                )
            )

        # Check for weak TLS versions (TLSv1, TLSv1.1)
        if tls_version in ("TLSv1", "TLSv1.1", "SSLv3", "SSLv2"):
            findings.append(
                WebFinding(
                    category="Cryptography & TLS",
                    title=f"Deprecated TLS Protocol Version Negotiated: {tls_version}",
                    severity=RiskSeverity.HIGH,
                    endpoint=f"https://{hostname}:{port}",
                    description=f"The server allows connections using deprecated {tls_version}. Modern standards mandate TLS 1.2 or TLS 1.3.",
                    evidence=f"Negotiated version: {tls_version}",
                    remediation="Disable SSLv2, SSLv3, TLS 1.0, and TLS 1.1 in web server configuration. Enforce TLS 1.2 and TLS 1.3 only.",
                    owasp_tag="A02:2021-Cryptographic Failures",
                    cwe_id="CWE-326",
                )
            )

        return info, findings

    except Exception:
        return None, []
