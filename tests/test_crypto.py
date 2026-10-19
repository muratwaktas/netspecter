"""
Unit tests for NetSpecter Advanced Cryptography & TLS/SSL Layer (netspecter.crypto).
Tests cipher suite classification, vulnerability heuristics (SWEET32, BEAST, RC4, PFS),
X.509 certificate validation with synthetic cryptographic certificates, protocol probers,
letter grade evaluation, and CLI command execution.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import patch

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from typer.testing import CliRunner

from netspecter.cli.main import app
from netspecter.core.models import RiskSeverity
from netspecter.crypto.certificates import TlsCertificateAuditor
from netspecter.crypto.ciphers import TlsCipherClassifier
from netspecter.crypto.engine import AsyncTlsAuditor
from netspecter.crypto.models import (
    CipherSuiteStrength,
    TlsFindingType,
    TlsProtocolVersion,
)
from netspecter.crypto.protocols import TlsProtocolProber

runner = CliRunner()


# ==============================================================================
# Helper to generate synthetic X.509 certificates in memory
# ==============================================================================


def create_synthetic_cert(
    common_name: str = "example.com",
    sans: list[str] | None = None,
    issuer_name: str | None = None,
    key_size: int = 2048,
    days_valid: int = 365,
    days_offset: int = 0,
    sig_hash: hashes.HashAlgorithm | None = None,
) -> bytes:
    """Dynamically generates an X.509 certificate in DER binary format."""
    hash_algo: Any = sig_hash if sig_hash is not None else hashes.SHA256()
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=key_size,
    )

    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Test Org"),
        ]
    )

    if issuer_name is None:
        issuer = subject
    else:
        issuer = x509.Name(
            [
                x509.NameAttribute(NameOID.COMMON_NAME, issuer_name),
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Test CA"),
            ]
        )

    now = datetime.now(UTC)
    not_before = now + timedelta(days=days_offset)
    not_after = not_before + timedelta(days=days_valid)

    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
    )

    if sans:
        dns_names = [x509.DNSName(san) for san in sans]
        builder = builder.add_extension(
            x509.SubjectAlternativeName(dns_names),
            critical=False,
        )

    cert = builder.sign(private_key=private_key, algorithm=hash_algo)
    return cert.public_bytes(serialization.Encoding.DER)


# ==============================================================================
# 1. CIPHER SUITE CLASSIFICATION & HEURISTICS TESTS
# ==============================================================================


def test_classify_tls13_modern_cipher() -> None:
    """Test classification of modern TLS 1.3 AEAD cipher suites."""
    cipher = TlsCipherClassifier.parse_cipher_suite(
        "TLS_AES_256_GCM_SHA384", TlsProtocolVersion.TLS1_3
    )
    assert cipher.strength == CipherSuiteStrength.RECOMMENDED
    assert cipher.forward_secrecy is True
    assert cipher.encryption == "AES-256-GCM"
    assert cipher.mac == "AEAD"
    assert cipher.bits == 256


def test_classify_tls12_secure_ecdhe_cipher() -> None:
    """Test classification of TLS 1.2 ECDHE cipher with PFS."""
    cipher = TlsCipherClassifier.parse_cipher_suite(
        "ECDHE-RSA-CHACHA20-POLY1305", TlsProtocolVersion.TLS1_2
    )
    assert cipher.strength == CipherSuiteStrength.RECOMMENDED
    assert cipher.forward_secrecy is True
    assert cipher.key_exchange == "ECDHE"
    assert cipher.encryption == "CHACHA20-POLY1305"


def test_classify_weak_static_rsa_cipher() -> None:
    """Test classification of legacy static RSA cipher without Forward Secrecy."""
    cipher = TlsCipherClassifier.parse_cipher_suite("AES128-SHA", TlsProtocolVersion.TLS1_2)
    assert cipher.strength == CipherSuiteStrength.WEAK
    assert cipher.forward_secrecy is False
    assert cipher.key_exchange == "RSA"
    assert cipher.mac == "SHA1"


def test_classify_insecure_3des_and_rc4() -> None:
    """Test detection of broken 3DES and RC4 ciphers."""
    c_3des = TlsCipherClassifier.parse_cipher_suite("DES-CBC3-SHA", TlsProtocolVersion.TLS1_2)
    assert c_3des.strength == CipherSuiteStrength.INSECURE
    assert c_3des.encryption == "3DES-EDE-CBC"

    c_rc4 = TlsCipherClassifier.parse_cipher_suite("RC4-MD5", TlsProtocolVersion.TLS1_2)
    assert c_rc4.strength == CipherSuiteStrength.INSECURE
    assert c_rc4.encryption == "RC4"


def test_vulnerability_heuristics_sweet32_and_rc4() -> None:
    """Test heuristics identifying SWEET32 (3DES) and RC4."""
    ciphers = [
        TlsCipherClassifier.parse_cipher_suite("ECDHE-RSA-DES-CBC3-SHA", TlsProtocolVersion.TLS1_2),
        TlsCipherClassifier.parse_cipher_suite("RC4-SHA", TlsProtocolVersion.TLS1_2),
    ]
    findings = TlsCipherClassifier.evaluate_vulnerabilities(ciphers, "test.local:443")
    titles = [f.title for f in findings]

    assert any("SWEET32" in t for t in titles)
    assert any("RC4" in t for t in titles)


def test_vulnerability_heuristics_beast_tls10_cbc() -> None:
    """Test BEAST vulnerability detection for TLS 1.0 CBC ciphers."""
    ciphers = [
        TlsCipherClassifier.parse_cipher_suite("AES256-SHA", TlsProtocolVersion.TLS1_0),
    ]
    findings = TlsCipherClassifier.evaluate_vulnerabilities(ciphers, "legacy.server.com:443")
    assert any("BEAST" in f.title for f in findings)


def test_vulnerability_heuristics_no_forward_secrecy() -> None:
    """Test flagging zero support for Perfect Forward Secrecy."""
    ciphers = [
        TlsCipherClassifier.parse_cipher_suite("AES128-SHA256", TlsProtocolVersion.TLS1_2),
        TlsCipherClassifier.parse_cipher_suite("AES256-SHA256", TlsProtocolVersion.TLS1_2),
    ]
    findings = TlsCipherClassifier.evaluate_vulnerabilities(ciphers, "no-pfs.server.com:443")
    assert any("Zero Support for Perfect Forward Secrecy" in f.title for f in findings)


# ==============================================================================
# 2. X.509 CERTIFICATE INSPECTION & PKI AUDIT TESTS
# ==============================================================================


def test_audit_certificate_valid_and_san_match() -> None:
    """Test parsing a valid X.509 certificate with wildcard SAN."""
    der = create_synthetic_cert(
        common_name="app.example.com",
        sans=["example.com", "*.example.com"],
        issuer_name="GlobalSign CA",
        key_size=2048,
        days_valid=90,
    )
    details, findings = TlsCertificateAuditor.audit_certificate(der, "api.example.com")

    assert details.subject_cn == "app.example.com"
    assert details.issuer_cn == "GlobalSign CA"
    assert details.public_key_type == "RSA"
    assert details.public_key_bits == 2048
    assert details.hostname_matches is True
    assert details.is_expired is False
    assert details.is_self_signed is False
    assert len(findings) == 0


def test_audit_certificate_expired() -> None:
    """Test detecting an expired certificate."""
    der = create_synthetic_cert(
        common_name="expired.example.com",
        days_valid=30,
        days_offset=-60,  # Created 60 days ago, expired 30 days ago
    )
    details, findings = TlsCertificateAuditor.audit_certificate(der, "expired.example.com")

    assert details.is_expired is True
    assert len(findings) >= 1
    expired_f = next(f for f in findings if "Expired" in f.title)
    assert expired_f.severity == RiskSeverity.CRITICAL
    assert expired_f.finding_type == TlsFindingType.CERTIFICATE_VULNERABILITY


def test_audit_certificate_self_signed() -> None:
    """Test detecting a self-signed certificate (subject == issuer)."""
    der = create_synthetic_cert(
        common_name="internal-router.local",
        issuer_name=None,  # Default makes issuer == subject
    )
    details, findings = TlsCertificateAuditor.audit_certificate(der, "internal-router.local")

    assert details.is_self_signed is True
    self_signed_f = next((f for f in findings if "Self-Signed" in f.title), None)
    assert self_signed_f is not None
    assert self_signed_f.severity == RiskSeverity.HIGH


def test_audit_certificate_hostname_mismatch() -> None:
    """Test detecting hostname mismatch between target and SANs."""
    der = create_synthetic_cert(
        common_name="target-a.com",
        sans=["target-a.com", "alt.target-a.com"],
    )
    details, findings = TlsCertificateAuditor.audit_certificate(der, "target-b.com")

    assert details.hostname_matches is False
    mismatch_f = next((f for f in findings if "Name Mismatch" in f.title), None)
    assert mismatch_f is not None
    assert mismatch_f.severity == RiskSeverity.HIGH


def test_audit_certificate_weak_key_length() -> None:
    """Test flagging RSA keys below 2048 bits."""
    der = create_synthetic_cert(
        common_name="weak-key.com",
        key_size=1024,
    )
    details, findings = TlsCertificateAuditor.audit_certificate(der, "weak-key.com")

    assert details.public_key_bits == 1024
    weak_key_f = next((f for f in findings if "Insecure Key Length" in f.title), None)
    assert weak_key_f is not None
    assert weak_key_f.severity == RiskSeverity.HIGH


def test_audit_certificate_weak_sha1_signature() -> None:
    """Test flagging legacy SHA-1 certificate signatures."""
    from unittest.mock import MagicMock

    with patch("cryptography.x509.load_der_x509_certificate") as mock_load:
        mock_cert = MagicMock()
        mock_cert.subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "sha1.com")])
        mock_cert.issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Valid CA")])
        mock_cert.extensions.get_extension_for_oid.side_effect = x509.ExtensionNotFound(
            "Extension not found", x509.oid.ExtensionOID.SUBJECT_ALTERNATIVE_NAME
        )
        mock_cert.not_valid_before_utc = datetime.now(UTC)
        mock_cert.not_valid_after_utc = datetime.now(UTC) + timedelta(days=90)
        mock_cert.public_key.return_value = rsa.generate_private_key(65537, 2048).public_key()
        mock_cert.signature_algorithm_oid._name = "sha1WithRSAEncryption"
        mock_cert.signature_hash_algorithm.name = "sha1"
        mock_cert.serial_number = 12345
        mock_load.return_value = mock_cert
        details, findings = TlsCertificateAuditor.audit_certificate(b"dummy_der", "sha1.com")

    assert "sha1" in details.signature_algorithm.lower()
    sha1_f = next((f for f in findings if "Weak Certificate Signature" in f.title), None)
    assert sha1_f is not None
    assert sha1_f.severity == RiskSeverity.HIGH


# ==============================================================================
# 3. PROTOCOL PROBER TESTS
# ==============================================================================


@pytest.mark.asyncio
async def test_protocol_prober_deprecated_versions() -> None:
    """Test protocol prober flags TLS 1.0 and 1.1 as deprecated."""
    prober = TlsProtocolProber()

    # Mock _sync_probe_version to simulate server supporting TLS 1.0, 1.2, and 1.3
    def mock_probe(host: str, port: int, ssl_ver) -> tuple[bool, str | None, int | None]:
        if ssl_ver.name in ("TLSv1", "TLSv1_2", "TLSv1_3"):
            return True, "ECDHE-RSA-AES256-GCM-SHA384", 256
        return False, None, None

    with patch.object(prober, "_sync_probe_version", side_effect=mock_probe):
        supported, ciphers, findings = await prober.probe_protocols("legacy.corp.net", 443)

    assert TlsProtocolVersion.TLS1_0 in supported
    assert TlsProtocolVersion.TLS1_2 in supported
    assert TlsProtocolVersion.TLS1_3 in supported
    assert len(findings) == 1
    assert "Deprecated Protocol Enabled: TLS 1.0" in findings[0].title


# ==============================================================================
# 4. ASYNC TLS AUDITOR ENGINE & GRADING TESTS
# ==============================================================================


@pytest.mark.asyncio
async def test_async_tls_auditor_grade_a_plus() -> None:
    """Test A+ grade for modern TLS 1.3 configuration with valid cert and PFS."""
    engine = AsyncTlsAuditor()

    # Simulate ideal server: TLS 1.2 & 1.3 only, modern PFS ciphers
    mock_supported = [TlsProtocolVersion.TLS1_2, TlsProtocolVersion.TLS1_3]
    mock_ciphers = [
        TlsCipherClassifier.parse_cipher_suite("TLS_AES_256_GCM_SHA384", TlsProtocolVersion.TLS1_3),
        TlsCipherClassifier.parse_cipher_suite(
            "ECDHE-RSA-AES256-GCM-SHA384", TlsProtocolVersion.TLS1_2
        ),
    ]

    valid_der = create_synthetic_cert(
        common_name="secure.bank.com",
        issuer_name="DigiCert Global Root CA",
        days_valid=120,
    )

    with (
        patch.object(
            engine.protocol_prober,
            "probe_protocols",
            return_value=(mock_supported, mock_ciphers, []),
        ),
        patch.object(engine.cert_auditor, "fetch_certificate", return_value=valid_der),
    ):
        report = await engine.audit("secure.bank.com:443")

    assert report.overall_grade == "A+"
    assert report.supports_pfs is True
    assert report.total_findings_count == 0


@pytest.mark.asyncio
async def test_async_tls_auditor_grade_f_on_critical_vulnerability() -> None:
    """Test F grade when server exhibits critical flaws (e.g. expired certificate)."""
    engine = AsyncTlsAuditor()

    mock_supported = [TlsProtocolVersion.TLS1_2]
    mock_ciphers = [
        TlsCipherClassifier.parse_cipher_suite(
            "ECDHE-RSA-AES256-GCM-SHA384", TlsProtocolVersion.TLS1_2
        ),
    ]

    expired_der = create_synthetic_cert(
        common_name="expired.bank.com",
        days_valid=10,
        days_offset=-50,
    )

    with (
        patch.object(
            engine.protocol_prober,
            "probe_protocols",
            return_value=(mock_supported, mock_ciphers, []),
        ),
        patch.object(engine.cert_auditor, "fetch_certificate", return_value=expired_der),
    ):
        report = await engine.audit("expired.bank.com")

    assert report.overall_grade == "F"
    assert report.has_critical_findings is True
    assert report.total_findings_count >= 1


# ==============================================================================
# 5. CLI COMMAND EXECUTION TESTS
# ==============================================================================


def test_cli_crypto_help() -> None:
    """Test CLI --help for crypto and tls subcommands."""
    result = runner.invoke(app, ["crypto", "--help"])
    assert result.exit_code == 0
    assert "audit" in result.stdout

    result_tls = runner.invoke(app, ["tls", "--help"])
    assert result_tls.exit_code == 0
    assert "audit" in result_tls.stdout


def test_cli_crypto_audit_mocked() -> None:
    """Test executing 'netspecter crypto audit' with mocked network."""
    valid_der = create_synthetic_cert("cli-test.com")

    with (
        patch.object(
            TlsProtocolProber,
            "probe_protocols",
            return_value=(
                [TlsProtocolVersion.TLS1_2],
                [
                    TlsCipherClassifier.parse_cipher_suite(
                        "ECDHE-RSA-AES128-GCM-SHA256", TlsProtocolVersion.TLS1_2
                    )
                ],
                [],
            ),
        ),
        patch.object(TlsCertificateAuditor, "fetch_certificate", return_value=valid_der),
    ):
        result = runner.invoke(app, ["crypto", "audit", "cli-test.com"])

    assert result.exit_code == 0
    assert "TLS/SSL Cryptographic Audit" in result.stdout
