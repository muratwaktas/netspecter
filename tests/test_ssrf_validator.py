"""
Unit tests for NetSpecter SSRF Validator & URL Normalizer.
Tests cloud metadata IP/host blocks, IP obfuscations (dword, hex, octal, short forms),
private RFC1918 ranges, DNS rebinding domains, and dangerous schemes.
"""

from __future__ import annotations

import ipaddress

from netspecter.core.models import RiskSeverity
from netspecter.web.ssrf_validator import (
    audit_ssrf_parameters,
    check_ssrf_safety,
    is_ip_private_or_reserved,
    parse_obfuscated_ipv4,
)


def test_parse_obfuscated_ipv4_representations() -> None:
    # 1. Decimal / Dword
    assert parse_obfuscated_ipv4("2130706433") == "127.0.0.1"
    # 2. Hex single integer
    assert parse_obfuscated_ipv4("0x7f000001") == "127.0.0.1"
    # 3. Dotted octal
    assert parse_obfuscated_ipv4("0177.0.0.1") == "127.0.0.1"
    # 4. Short form (127.1 -> 127.0.0.1)
    assert parse_obfuscated_ipv4("127.1") == "127.0.0.1"
    # 5. Non-IP domain should return None
    assert parse_obfuscated_ipv4("example.com") is None


def test_is_ip_private_or_reserved() -> None:
    # Loopback
    is_priv, reason = is_ip_private_or_reserved(ipaddress.ip_address("127.0.0.1"))
    assert is_priv is True
    assert "Loopback" in reason

    # Private RFC1918
    is_priv, _ = is_ip_private_or_reserved(ipaddress.ip_address("192.168.1.1"))
    assert is_priv is True

    is_priv, _ = is_ip_private_or_reserved(ipaddress.ip_address("10.0.0.5"))
    assert is_priv is True

    # Cloud Metadata
    is_priv, reason = is_ip_private_or_reserved(ipaddress.ip_address("169.254.169.254"))
    assert is_priv is True

    # Public IP
    is_priv, _ = is_ip_private_or_reserved(ipaddress.ip_address("93.184.216.34"))
    assert is_priv is False


def test_check_ssrf_safety_dangerous_schemes() -> None:
    is_safe, reason, sev = check_ssrf_safety("file:///etc/passwd")
    assert is_safe is False
    assert "Dangerous URI scheme" in reason
    assert sev == RiskSeverity.CRITICAL

    is_safe, _, sev = check_ssrf_safety("gopher://127.0.0.1:6379/_flushall")
    assert is_safe is False
    assert sev == RiskSeverity.CRITICAL


def test_check_ssrf_safety_cloud_metadata() -> None:
    # AWS / Azure / DigitalOcean IMDS
    is_safe, reason, sev = check_ssrf_safety("http://169.254.169.254/latest/meta-data/")
    assert is_safe is False
    assert sev == RiskSeverity.CRITICAL

    # GCP internal metadata
    is_safe, reason, sev = check_ssrf_safety("http://metadata.google.internal/computeMetadata/v1/")
    assert is_safe is False
    assert "internal cloud metadata" in reason
    assert sev == RiskSeverity.CRITICAL


def test_check_ssrf_safety_dns_rebinding_and_obfuscation() -> None:
    # Rebinding domain
    is_safe, reason, sev = check_ssrf_safety("http://127.0.0.1.nip.io/api")
    assert is_safe is False
    assert "DNS rebinding" in reason
    assert sev == RiskSeverity.HIGH

    # Obfuscated dword IP pointing to localhost
    is_safe, reason, sev = check_ssrf_safety("http://2130706433/admin")
    assert is_safe is False
    assert "forbidden address" in reason

    # Legitimate external URL
    is_safe, reason, sev = check_ssrf_safety("https://api.github.com/users/octocat")
    assert is_safe is True
    assert sev is None


def test_audit_ssrf_parameters() -> None:
    params = {
        "webhook": "http://169.254.169.254/latest/user-data",
        "normal_text": "hello_world",
        "url": "https://example.com/feed.xml",
    }
    findings = audit_ssrf_parameters("https://app.target.com/api/settings", params)
    assert len(findings) == 1
    f = findings[0]
    assert "SSRF" in f.category
    assert f.severity == RiskSeverity.CRITICAL
    assert "webhook" in f.title
