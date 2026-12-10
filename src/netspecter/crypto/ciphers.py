"""
NetSpecter TLS Cipher Suite Analyzer & Vulnerability Heuristics.
Classifies cipher suites across strength categories (RECOMMENDED, SECURE, WEAK, INSECURE),
detects key exchange mechanisms, evaluates Perfect Forward Secrecy (PFS), and flags
historic cryptographic vulnerabilities including SWEET32, BEAST, POODLE, and RC4.
"""

from __future__ import annotations

import logging
import re

from netspecter.core.models import RiskSeverity
from netspecter.crypto.models import (
    CipherSuiteStrength,
    TlsCipherFinding,
    TlsFinding,
    TlsFindingType,
    TlsProtocolVersion,
)

logger = logging.getLogger("netspecter.crypto.ciphers")

# Regex patterns for cipher component extraction
RE_KEY_EXCHANGE = [
    (re.compile(r"ECDHE", re.IGNORECASE), "ECDHE", True),
    (re.compile(r"DHE|EDH", re.IGNORECASE), "DHE", True),
    (re.compile(r"AECDH|ADH", re.IGNORECASE), "ANONYMOUS", False),
    (re.compile(r"PSK", re.IGNORECASE), "PSK", False),
    (re.compile(r"^TLS_(AES|CHACHA)", re.IGNORECASE), "ECDHE", True),  # TLS 1.3 default ephemeral
    (re.compile(r"RSA", re.IGNORECASE), "RSA", False),
]

RE_ENCRYPTION = [
    (re.compile(r"CHACHA20", re.IGNORECASE), "CHACHA20-POLY1305", 256),
    (re.compile(r"AES[-_]?256[-_]?GCM", re.IGNORECASE), "AES-256-GCM", 256),
    (re.compile(r"AES[-_]?128[-_]?GCM", re.IGNORECASE), "AES-128-GCM", 128),
    (re.compile(r"AES[-_]?256[-_]?CCM", re.IGNORECASE), "AES-256-CCM", 256),
    (re.compile(r"AES[-_]?128[-_]?CCM", re.IGNORECASE), "AES-128-CCM", 128),
    (re.compile(r"AES[-_]?256[-_]?CBC|AES[-_]?256", re.IGNORECASE), "AES-256-CBC", 256),
    (re.compile(r"AES[-_]?128[-_]?CBC|AES[-_]?128", re.IGNORECASE), "AES-128-CBC", 128),
    (re.compile(r"3DES|DES-CBC3", re.IGNORECASE), "3DES-EDE-CBC", 112),
    (re.compile(r"DES-CBC|DES40", re.IGNORECASE), "DES", 56),
    (re.compile(r"RC4", re.IGNORECASE), "RC4", 128),
    (re.compile(r"NULL", re.IGNORECASE), "NULL", 0),
]

RE_MAC = [
    (re.compile(r"GCM|POLY1305|CCM", re.IGNORECASE), "AEAD"),
    (re.compile(r"SHA384", re.IGNORECASE), "SHA384"),
    (re.compile(r"SHA256", re.IGNORECASE), "SHA256"),
    (re.compile(r"SHA1|SHA", re.IGNORECASE), "SHA1"),
    (re.compile(r"MD5", re.IGNORECASE), "MD5"),
]


class TlsCipherClassifier:
    """Classifies TLS cipher suites and identifies cryptographic weaknesses."""

    @classmethod
    def parse_cipher_suite(cls, cipher_name: str, protocol: TlsProtocolVersion) -> TlsCipherFinding:
        """
        Parse raw cipher suite name into structured component analysis and security rating.
        """
        clean_name = cipher_name.strip()

        # 1. Key Exchange & Forward Secrecy
        kex = "RSA"
        pfs = False
        for pattern, kex_name, has_pfs in RE_KEY_EXCHANGE:
            if pattern.search(clean_name):
                kex = kex_name
                pfs = has_pfs
                break

        # 2. Encryption Algorithm & Bit Length
        enc = "AES-GCM"
        bits = 256
        for pattern, enc_name, bit_len in RE_ENCRYPTION:
            if pattern.search(clean_name):
                enc = enc_name
                bits = bit_len
                break

        # 3. MAC Algorithm
        mac = "AEAD"
        for pattern, mac_name in RE_MAC:
            if pattern.search(clean_name):
                mac = mac_name
                break

        # 4. Strength Categorization
        strength = cls._determine_strength(clean_name, enc, mac, pfs, protocol)

        return TlsCipherFinding(
            protocol=protocol,
            cipher_name=clean_name,
            strength=strength,
            key_exchange=kex,
            encryption=enc,
            mac=mac,
            forward_secrecy=pfs,
            bits=bits,
        )

    @staticmethod
    def _determine_strength(
        name: str, enc: str, mac: str, pfs: bool, protocol: TlsProtocolVersion
    ) -> CipherSuiteStrength:
        """Evaluate overall cryptographic strength based on algorithms and modes."""
        upper = name.upper()

        # Insecure algorithms (Broken / Cryptographically Insecure)
        if any(
            bad in upper for bad in ("RC4", "3DES", "DES", "NULL", "EXPORT", "ANON", "ADH", "AECDH")
        ):
            return CipherSuiteStrength.INSECURE

        if enc in ("RC4", "3DES-EDE-CBC", "DES", "NULL"):
            return CipherSuiteStrength.INSECURE

        # Modern TLS 1.3 AEAD ciphers
        if protocol == TlsProtocolVersion.TLS1_3 or "GCM" in upper or "CHACHA20" in upper:
            if pfs:
                return CipherSuiteStrength.RECOMMENDED
            return CipherSuiteStrength.SECURE

        # Weak algorithms (CBC with SHA-1 or static RSA key exchange without Forward Secrecy)
        if not pfs or mac in ("SHA1", "MD5") or "CBC" in enc:
            return CipherSuiteStrength.WEAK

        return CipherSuiteStrength.SECURE

    @classmethod
    def evaluate_vulnerabilities(
        cls, ciphers: list[TlsCipherFinding], target: str
    ) -> list[TlsFinding]:
        """
        Analyze candidate cipher list for historic cryptographic vulnerabilities.
        Checks: SWEET32 (3DES), RC4 (Bar Mitzvah), BEAST (TLS 1.0 CBC), and lack of Forward Secrecy.
        """
        findings: list[TlsFinding] = []

        # 1. SWEET32 Vulnerability (CVE-2016-2183) - 64-bit block ciphers like 3DES
        has_3des = [c for c in ciphers if "3DES" in c.encryption]
        if has_3des:
            findings.append(
                TlsFinding(
                    finding_type=TlsFindingType.PROTOCOL_VULNERABILITY,
                    title="SWEET32 Vulnerability: 64-bit Block Ciphers Supported (3DES)",
                    severity=RiskSeverity.MEDIUM,
                    target=target,
                    description=(
                        "The server supports 3DES ciphers with a 64-bit block size. Birthday attacks "
                        "allow remote attackers to decrypt sensitive HTTP cookies and tokens (CVE-2016-2183)."
                    ),
                    evidence=f"Supported 3DES Ciphers: {', '.join(c.cipher_name for c in has_3des)}",
                    remediation="Disable 3DES and all 64-bit block cipher suites in web server and TLS termination configuration.",
                    cwe_id="CWE-327",
                )
            )

        # 2. RC4 Stream Cipher Exposure (RFC 7465 / CVE-2013-2566)
        has_rc4 = [c for c in ciphers if "RC4" in c.encryption]
        if has_rc4:
            findings.append(
                TlsFinding(
                    finding_type=TlsFindingType.INSECURE_CIPHER_SUITE,
                    title="Insecure RC4 Stream Cipher Supported (Bar Mitzvah / NOMORE)",
                    severity=RiskSeverity.HIGH,
                    target=target,
                    description=(
                        "RC4 possesses multiple statistical biases in its keystream. RFC 7465 prohibits "
                        "the use of RC4 cipher suites in all TLS versions."
                    ),
                    evidence=f"Supported RC4 Ciphers: {', '.join(c.cipher_name for c in has_rc4)}",
                    remediation="Disable RC4 cipher suites immediately and enforce modern AES-GCM or ChaCha20-Poly1305.",
                    cwe_id="CWE-327",
                )
            )

        # 3. BEAST Vulnerability (CVE-2011-3389) - TLS 1.0 with CBC Ciphers
        tls1_cbc = [
            c for c in ciphers if c.protocol == TlsProtocolVersion.TLS1_0 and "CBC" in c.encryption
        ]
        if tls1_cbc:
            findings.append(
                TlsFinding(
                    finding_type=TlsFindingType.PROTOCOL_VULNERABILITY,
                    title="BEAST Vulnerability: TLS 1.0 with CBC Ciphers Supported",
                    severity=RiskSeverity.MEDIUM,
                    target=target,
                    description=(
                        "The server supports TLS 1.0 with CBC cipher suites. An attacker can predict initialization vectors (IVs) "
                        "and decrypt plaintext HTTPS session cookies (CVE-2011-3389)."
                    ),
                    evidence=f"TLS 1.0 CBC Ciphers: {', '.join(c.cipher_name for c in tls1_cbc[:3])}",
                    remediation="Disable TLS 1.0 and migrate strictly to TLS 1.2+ with AEAD ciphers (GCM / Poly1305).",
                    cwe_id="CWE-327",
                )
            )

        # 4. Lack of Perfect Forward Secrecy (PFS)
        static_rsa = [
            c
            for c in ciphers
            if not c.forward_secrecy and c.strength != CipherSuiteStrength.INSECURE
        ]
        if static_rsa and not any(c.forward_secrecy for c in ciphers):
            findings.append(
                TlsFinding(
                    finding_type=TlsFindingType.NO_FORWARD_SECRECY,
                    title="Zero Support for Perfect Forward Secrecy (PFS)",
                    severity=RiskSeverity.HIGH,
                    target=target,
                    description=(
                        "The server only supports static RSA key exchange. If the server private key is ever compromised, "
                        "all previously recorded encrypted communications can be decrypted retroactively."
                    ),
                    evidence=f"Static RSA Ciphers: {', '.join(c.cipher_name for c in static_rsa[:4])}",
                    remediation="Prioritize ECDHE (Elliptic Curve Diffie-Hellman Ephemeral) or DHE cipher suites.",
                    cwe_id="CWE-327",
                )
            )

        return findings
