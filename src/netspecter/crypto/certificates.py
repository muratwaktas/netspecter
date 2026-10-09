"""
NetSpecter X.509 Certificate and PKI Trust Auditor.
Parses DER/PEM binary certificates using the cryptography engine, evaluates validity bounds,
self-signed indicators, signature algorithm hashing, RSA/EC key length, Subject Alternative Names (SANs),
and hostname wildcard match compliance.
"""

from __future__ import annotations

import asyncio
import fnmatch
import logging
import socket
import ssl
from datetime import UTC, datetime

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, rsa
from cryptography.x509.oid import ExtensionOID

from netspecter.core.models import RiskSeverity
from netspecter.crypto.models import (
    TlsCertificateDetails,
    TlsFinding,
    TlsFindingType,
)

logger = logging.getLogger("netspecter.crypto.certificates")


class TlsCertificateAuditor:
    """Audits X.509 SSL/TLS certificates and PKI configuration posture."""

    def __init__(self, timeout: float = 4.0) -> None:
        self.timeout = timeout

    def _sync_fetch_der_cert(self, host: str, port: int) -> bytes | None:
        """Fetch raw DER-encoded X.509 certificate from live socket handshake."""
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        try:
            with socket.create_connection((host, port), timeout=self.timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    der_bytes = ssock.getpeercert(binary_form=True)
                    return der_bytes
        except Exception as e:
            logger.debug("Failed to fetch peer certificate from %s:%d: %s", host, port, e)
            return None

    async def fetch_certificate(self, host: str, port: int = 443) -> bytes | None:
        """Asynchronously retrieve DER certificate bytes from endpoint."""
        return await asyncio.to_thread(self._sync_fetch_der_cert, host, port)

    @classmethod
    def audit_certificate(
        cls, der_bytes: bytes, target_hostname: str
    ) -> tuple[TlsCertificateDetails, list[TlsFinding]]:
        """
        Perform deep cryptographic inspection of DER X.509 certificate.

        Returns:
            tuple[TlsCertificateDetails, list[TlsFinding]]: Parsed attributes and discovered vulnerabilities.
        """
        cert = x509.load_der_x509_certificate(der_bytes)
        findings: list[TlsFinding] = []

        # 1. Extract Subject & Issuer attributes
        def get_attr(name_obj: x509.Name, oid: x509.ObjectIdentifier) -> str:
            vals = name_obj.get_attributes_for_oid(oid)
            return vals[0].value if vals and isinstance(vals[0].value, str) else ""

        subject_cn = get_attr(cert.subject, x509.NameOID.COMMON_NAME)
        subject_org = get_attr(cert.subject, x509.NameOID.ORGANIZATION_NAME)
        issuer_cn = get_attr(cert.issuer, x509.NameOID.COMMON_NAME)
        issuer_org = get_attr(cert.issuer, x509.NameOID.ORGANIZATION_NAME)

        # 2. Extract Subject Alternative Names (SANs)
        sans: list[str] = []
        try:
            san_ext = cert.extensions.get_extension_for_oid(
                ExtensionOID.SUBJECT_ALTERNATIVE_NAME
            )
            san_val = san_ext.value
            if isinstance(san_val, x509.SubjectAlternativeName):
                sans = san_val.get_values_for_type(x509.DNSName)
        except x509.ExtensionNotFound:
            pass

        # 3. Validity Bounds & Expiration
        now = datetime.now(UTC)
        valid_from = cert.not_valid_before_utc
        valid_to = cert.not_valid_after_utc

        is_expired = now > valid_to
        is_not_yet_valid = now < valid_from
        days_remaining = (valid_to - now).days

        # 4. Self-signed check (subject == issuer)
        is_self_signed = cert.subject == cert.issuer

        # 5. Public Key Type & Bit Size
        pub_key = cert.public_key()
        pub_key_type = "UNKNOWN"
        pub_key_bits = 0

        if isinstance(pub_key, rsa.RSAPublicKey):
            pub_key_type = "RSA"
            pub_key_bits = pub_key.key_size
        elif isinstance(pub_key, ec.EllipticCurvePublicKey):
            pub_key_type = "EC"
            pub_key_bits = pub_key.key_size
        elif isinstance(pub_key, dsa.DSAPublicKey):
            pub_key_type = "DSA"
            pub_key_bits = pub_key.key_size
        else:
            pub_key_type = pub_key.__class__.__name__

        # 6. Signature Algorithm Hash
        sig_algo_name = cert.signature_algorithm_oid._name
        sig_hash_name = cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else ""

        # 7. Hostname Verification (RFC 6125 / wildcard support)
        clean_target = target_hostname.lower().split(":")[0]
        candidate_names = [name.lower() for name in sans]
        if subject_cn:
            candidate_names.append(subject_cn.lower())

        hostname_matches = False
        for pattern in candidate_names:
            if pattern == clean_target or fnmatch.fnmatch(clean_target, pattern):
                hostname_matches = True
                break

        # 8. Certificate Transparency (SCT count)
        sct_count = 0
        try:
            sct_ext = cert.extensions.get_extension_for_oid(
                ExtensionOID.PRECERT_SIGNED_CERTIFICATE_TIMESTAMPS
            )
            if hasattr(sct_ext.value, "__len__"):
                sct_count = len(sct_ext.value)  # type: ignore[arg-type]
        except (x509.ExtensionNotFound, Exception):
            pass

        details = TlsCertificateDetails(
            subject_cn=subject_cn,
            organization=subject_org,
            issuer_cn=issuer_cn,
            issuer_org=issuer_org,
            subject_alt_names=sans,
            serial_number=f"{cert.serial_number:X}",
            valid_from=valid_from.strftime("%Y-%m-%d %H:%M:%S UTC"),
            valid_to=valid_to.strftime("%Y-%m-%d %H:%M:%S UTC"),
            days_remaining=days_remaining,
            is_expired=is_expired,
            is_self_signed=is_self_signed,
            signature_algorithm=sig_algo_name,
            public_key_type=pub_key_type,
            public_key_bits=pub_key_bits,
            ocsp_stapled=False,
            sct_count=sct_count,
            hostname_matches=hostname_matches,
        )

        # ======================================================================
        # VULNERABILITY AUDITING CHECKS
        # ======================================================================

        # 1. Expired Certificate
        if is_expired:
            findings.append(
                TlsFinding(
                    finding_type=TlsFindingType.CERTIFICATE_VULNERABILITY,
                    title="Expired SSL/TLS Certificate in Production",
                    severity=RiskSeverity.CRITICAL,
                    target=target_hostname,
                    description=(
                        f"The certificate expired on {details.valid_to} ({abs(days_remaining)} days ago). "
                        "Browsers and API clients will reject connections with security warnings."
                    ),
                    evidence=f"Valid To: {details.valid_to} | Current Time: {now.strftime('%Y-%m-%d %H:%M:%S UTC')}",
                    remediation="Renew and deploy an active TLS certificate from a trusted Certificate Authority (CA) immediately.",
                    cwe_id="CWE-298",
                )
            )
        elif is_not_yet_valid:
            findings.append(
                TlsFinding(
                    finding_type=TlsFindingType.CERTIFICATE_VULNERABILITY,
                    title="Certificate Not Yet Valid",
                    severity=RiskSeverity.HIGH,
                    target=target_hostname,
                    description=f"The certificate validity period begins in the future: {details.valid_from}.",
                    evidence=f"Valid From: {details.valid_from}",
                    remediation="Check server clock synchronization (NTP) or verify certificate activation date.",
                    cwe_id="CWE-298",
                )
            )
        elif days_remaining <= 14:
            findings.append(
                TlsFinding(
                    finding_type=TlsFindingType.CERTIFICATE_VULNERABILITY,
                    title=f"SSL/TLS Certificate Expiring Soon ({days_remaining} days left)",
                    severity=RiskSeverity.MEDIUM,
                    target=target_hostname,
                    description=f"The certificate will expire on {details.valid_to} in {days_remaining} days.",
                    evidence=f"Expires: {details.valid_to} ({days_remaining} days remaining)",
                    remediation="Automate certificate renewal before the current certificate lapses.",
                    cwe_id="CWE-298",
                )
            )

        # 2. Self-Signed Certificate
        if is_self_signed:
            findings.append(
                TlsFinding(
                    finding_type=TlsFindingType.CERTIFICATE_VULNERABILITY,
                    title="Self-Signed SSL/TLS Certificate Detected",
                    severity=RiskSeverity.HIGH,
                    target=target_hostname,
                    description=(
                        f"The certificate is self-signed (Issuer '{issuer_cn}' equals Subject '{subject_cn}'). "
                        "Clients cannot establish trust, rendering traffic vulnerable to Man-in-the-Middle (MitM) attacks."
                    ),
                    evidence=f"Subject: {subject_cn} | Issuer: {issuer_cn}",
                    remediation="Replace self-signed certificate with one issued by a publicly trusted CA (e.g. Let's Encrypt).",
                    cwe_id="CWE-295",
                )
            )

        # 3. Hostname Verification Mismatch
        if not hostname_matches and clean_target not in ("localhost", "127.0.0.1"):
            sans_str = ", ".join(sans[:5]) if sans else subject_cn
            findings.append(
                TlsFinding(
                    finding_type=TlsFindingType.CERTIFICATE_VULNERABILITY,
                    title=f"Certificate Name Mismatch for Host '{target_hostname}'",
                    severity=RiskSeverity.HIGH,
                    target=target_hostname,
                    description=(
                        f"The target hostname '{target_hostname}' is not present in the certificate's Subject Common Name "
                        f"or Subject Alternative Names (SANs: {sans_str})."
                    ),
                    evidence=f"Target: {clean_target} | Certificate SANs: {sans_str}",
                    remediation="Issue a new certificate including the target domain in the Subject Alternative Name (SAN) list.",
                    cwe_id="CWE-297",
                )
            )

        # 4. Weak Signature Algorithm (SHA-1 / MD5)
        if (
            any(weak in sig_hash_name.lower() for weak in ("sha1", "md5"))
            or "sha1" in sig_algo_name.lower()
        ):
            findings.append(
                TlsFinding(
                    finding_type=TlsFindingType.CERTIFICATE_VULNERABILITY,
                    title=f"Weak Certificate Signature Algorithm: {sig_algo_name}",
                    severity=RiskSeverity.HIGH,
                    target=target_hostname,
                    description=(
                        f"The certificate is signed using {sig_algo_name}. SHA-1 and MD5 collision vulnerabilities "
                        "allow attackers to forge fraudulent certificates."
                    ),
                    evidence=f"Signature Algorithm: {sig_algo_name}",
                    remediation="Reissue certificate using SHA-256 (e.g. SHA256withRSA) or SHA-384.",
                    cwe_id="CWE-328",
                )
            )

        # 5. Weak Key Length (< 2048-bit RSA or < 224-bit EC)
        if (pub_key_type == "RSA" and pub_key_bits < 2048) or (
            pub_key_type == "EC" and pub_key_bits < 224
        ):
            findings.append(
                TlsFinding(
                    finding_type=TlsFindingType.CERTIFICATE_VULNERABILITY,
                    title=f"Insecure Key Length: {pub_key_type} {pub_key_bits}-bit",
                    severity=RiskSeverity.HIGH,
                    target=target_hostname,
                    description=(
                        f"The certificate public key size ({pub_key_bits}-bit) is insufficient according to NIST SP 800-57 guidelines. "
                        "Keys below 2048 bits for RSA are susceptible to factorization attacks."
                    ),
                    evidence=f"Key: {pub_key_type} {pub_key_bits} bits",
                    remediation="Generate a new private key with at least 2048 bits (RSA) or 256 bits (ECDSA/P-256).",
                    cwe_id="CWE-326",
                )
            )

        return details, findings
