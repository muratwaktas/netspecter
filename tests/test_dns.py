"""
Tests for NetSpecter DNS Reconnaissance & Mail Security Auditing.
"""

import httpx
import pytest

from netspecter.core.models import DnsRecord, RiskSeverity
from netspecter.dns.engine import normalize_domain
from netspecter.dns.records import audit_email_security
from netspecter.dns.takeover import audit_subdomain_takeover


def test_normalize_domain():
    assert normalize_domain("https://example.com/test") == "example.com"
    assert normalize_domain("HTTP://SUB.EXAMPLE.COM:8080") == "sub.example.com"
    assert normalize_domain("example.com.") == "example.com"
    assert normalize_domain("target.org") == "target.org"


@pytest.mark.asyncio
async def test_audit_email_security_missing():
    # Domain with only an A record (no SPF, no DMARC)
    records = [DnsRecord(record_type="A", value="93.184.216.34")]
    audit, findings = await audit_email_security("test-domain.invalid", records)

    assert not audit.has_spf
    assert not audit.has_dmarc
    titles = [f.title for f in findings]
    assert any("Missing SPF" in t for t in titles)
    assert any("Missing DMARC" in t for t in titles)


@pytest.mark.asyncio
async def test_audit_email_security_vulnerable_plus_all():
    # SPF with +all allows anyone to spoof email
    records = [
        DnsRecord(record_type="TXT", value="v=spf1 +all"),
    ]
    audit, findings = await audit_email_security("test-domain.invalid", records)

    assert audit.has_spf
    assert any(f.severity == RiskSeverity.HIGH for f in findings)
    assert any("+all" in f.title for f in findings)


@pytest.mark.asyncio
async def test_audit_email_security_hardened():
    records = [
        DnsRecord(record_type="TXT", value="v=spf1 mx -all"),
    ]
    audit, findings = await audit_email_security("test-domain.invalid", records)

    assert audit.has_spf
    # No SPF issues flagged
    assert not any("SPF" in f.title for f in findings)


@pytest.mark.asyncio
async def test_subdomain_takeover_detection():
    # Mock httpx response for an abandoned GitHub Pages site
    handler = httpx.MockTransport(
        lambda request: httpx.Response(
            status_code=404,
            text="There isn't a GitHub Pages site here.",
        )
    )

    async with httpx.AsyncClient(transport=handler) as client:
        is_vuln, provider, finding = await audit_subdomain_takeover(
            client=client,
            subdomain="dev.target.invalid",
            cname="my-deleted-app.github.io",
        )

        assert is_vuln is True
        assert provider == "GitHub Pages"
        assert finding is not None
        assert finding.severity == RiskSeverity.CRITICAL
        assert "Subdomain Takeover" in finding.category
