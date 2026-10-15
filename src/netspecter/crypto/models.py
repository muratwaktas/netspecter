"""
NetSpecter Advanced Cryptography & TLS/SSL Protocol Suite Models.
Defines strongly-typed Pydantic v2 schemas for protocol versions, cipher suites,
certificate chain attributes, vulnerability heuristics (BEAST, SWEET32, POODLE),
and automated letter grading (A+ to F).
"""

from __future__ import annotations

from enum import StrEnum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, model_validator

from netspecter.core.models import RiskSeverity, WebFinding


class TlsProtocolVersion(StrEnum):
    """Supported and legacy SSL/TLS protocol versions."""

    SSLV2 = "SSL 2.0"
    SSLV3 = "SSL 3.0"
    TLS1_0 = "TLS 1.0"
    TLS1_1 = "TLS 1.1"
    TLS1_2 = "TLS 1.2"
    TLS1_3 = "TLS 1.3"


class CipherSuiteStrength(StrEnum):
    """Categorical evaluation of cryptographic cipher strength."""

    RECOMMENDED = "RECOMMENDED"  # Modern AEAD (TLS 1.3, ChaCha20, AES-GCM with ECDHE)
    SECURE = "SECURE"  # Strong (AES-GCM/CBC with SHA256 and PFS)
    STRONG = "SECURE"  # Alias for backward compatibility
    WEAK = "WEAK"  # Deprecated or vulnerable modes (CBC-SHA1, static RSA key exchange)
    INSECURE = "INSECURE"  # Broken algorithms (RC4, 3DES, DES, EXPORT, NULL, ANON)
    BROKEN = "INSECURE"


class TlsFindingType(StrEnum):
    """Classification for identified cryptographic and TLS configuration risks."""

    DEPRECATED_PROTOCOL = "Deprecated TLS/SSL Protocol"
    INSECURE_CIPHER_SUITE = "Insecure / Broken Cipher Suite"
    WEAK_CIPHER_SUITE = "Weak Cipher Suite / Mode"
    NO_FORWARD_SECRECY = "Lack of Perfect Forward Secrecy (PFS)"
    CERTIFICATE_VULNERABILITY = "Certificate Validation / PKI Flaw"
    PROTOCOL_VULNERABILITY = "Known Protocol Flaw (SWEET32/BEAST/POODLE)"


class TlsCipherFinding(BaseModel):
    """Evaluation of an individual negotiated or supported cipher suite."""

    model_config = ConfigDict(extra="allow")

    protocol: TlsProtocolVersion = TlsProtocolVersion.TLS1_2
    cipher_name: str = ""
    strength: CipherSuiteStrength = CipherSuiteStrength.SECURE
    cipher_suite: str | None = None
    protocol_version: str | None = None
    risk_severity: Any = None
    vulnerabilities: list[str] = Field(default_factory=list)
    key_exchange: str = "ECDHE"  # ECDHE, DHE, RSA, PSK, etc.
    encryption: str = "AES-GCM"  # AES-256-GCM, CHACHA20, 3DES-CBC, RC4, etc.
    mac: str = "AEAD"  # AEAD, SHA256, SHA384, SHA1, MD5
    forward_secrecy: bool = True
    bits: int = 256

    @model_validator(mode="before")
    @classmethod
    def normalize_fields(cls, data: Any) -> Any:
        if isinstance(data, dict):
            data = dict(data)
            if "cipher_suite" in data and "cipher_name" not in data:
                data["cipher_name"] = data["cipher_suite"]
            if "protocol_version" in data and "protocol" not in data:
                pv = str(data["protocol_version"]).upper().replace("V", " ").replace("_", " ")
                if "1.0" in pv:
                    data["protocol"] = TlsProtocolVersion.TLS1_0
                elif "1.1" in pv:
                    data["protocol"] = TlsProtocolVersion.TLS1_1
                elif "1.2" in pv:
                    data["protocol"] = TlsProtocolVersion.TLS1_2
                elif "1.3" in pv:
                    data["protocol"] = TlsProtocolVersion.TLS1_3
                elif "2.0" in pv or "SSL2" in pv:
                    data["protocol"] = TlsProtocolVersion.SSLV2
                elif "3.0" in pv or "SSL3" in pv:
                    data["protocol"] = TlsProtocolVersion.SSLV3
                else:
                    data["protocol"] = TlsProtocolVersion.TLS1_2
        return data


class TlsCertificateDetails(BaseModel):
    """Parsed X.509 certificate and PKI trust attributes."""

    subject_cn: str = ""
    organization: str = ""
    issuer_cn: str = ""
    issuer_org: str = ""
    subject_alt_names: list[str] = Field(default_factory=list)
    serial_number: str = ""
    valid_from: str = ""
    valid_to: str = ""
    days_remaining: int = 0
    is_expired: bool = False
    is_self_signed: bool = False
    signature_algorithm: str = "sha256WithRSAEncryption"
    public_key_type: str = "RSA"  # RSA, EC, Ed25519
    public_key_bits: int = 2048
    ocsp_stapled: bool = False
    sct_count: int = 0
    hostname_matches: bool = True


class TlsFinding(BaseModel):
    """Individual TLS/SSL cryptographic configuration or certificate finding."""

    id: str = Field(default_factory=lambda: str(uuid4())[:8])
    finding_type: TlsFindingType
    title: str
    severity: RiskSeverity
    target: str
    description: str
    evidence: str
    remediation: str
    cwe_id: str = "CWE-326"

    def to_web_finding(self) -> WebFinding:
        """Convert TLS finding to core NetSpecter WebFinding schema."""
        return WebFinding(
            id=self.id,
            category=f"Cryptographic Architecture - {self.finding_type.value}",
            title=self.title,
            severity=self.severity,
            endpoint=self.target,
            description=self.description,
            evidence=self.evidence,
            remediation=self.remediation,
            owasp_tag="A02:2021-Cryptographic Failures",
            cwe_id=self.cwe_id,
        )


class TlsAuditReport(BaseModel):
    """Comprehensive TLS/SSL protocol, cipher suite, and certificate audit report."""

    model_config = ConfigDict(extra="allow")

    host: str = ""
    port: int = 443
    target_host: str | None = None
    target_port: int | None = None
    insecure_ciphers_count: int | None = None
    supported_protocols: list[TlsProtocolVersion] = Field(default_factory=list)
    deprecated_protocols: list[TlsProtocolVersion] = Field(default_factory=list)
    ciphers: list[TlsCipherFinding] = Field(default_factory=list)
    certificate: TlsCertificateDetails | None = None
    overall_grade: str = "A"  # A+, A, B, C, D, F
    findings: list[TlsFinding] = Field(default_factory=list)
    duration_seconds: float = 0.0

    @model_validator(mode="before")
    @classmethod
    def _normalize_host_port(cls, data: Any) -> Any:
        if isinstance(data, dict):
            if "target_host" in data and "host" not in data:
                data["host"] = data["target_host"]
            if "target_port" in data and "port" not in data:
                data["port"] = data["target_port"]
        return data

    @property
    def total_findings_count(self) -> int:
        """Count of identified security issues."""
        return len(self.findings)

    @property
    def has_critical_findings(self) -> bool:
        """Whether any CRITICAL risk severity issues were identified."""
        return any(f.severity == RiskSeverity.CRITICAL for f in self.findings)

    @property
    def supports_pfs(self) -> bool:
        """Whether negotiated ciphers enforce Perfect Forward Secrecy."""
        return any(c.forward_secrecy for c in self.ciphers) if self.ciphers else False
