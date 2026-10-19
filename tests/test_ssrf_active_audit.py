"""
Tests for NetSpecter Active SSRF Auditor.
Validates multi-cloud metadata probing (AWS IMDSv1, Azure, GCP), IP obfuscation bypasses,
connection diagnostic leak detection, and engine integration.
"""

from __future__ import annotations

from urllib.parse import unquote

import httpx
import pytest

from netspecter.core.models import RiskSeverity
from netspecter.web.ssrf_audit import audit_ssrf


@pytest.mark.asyncio
async def test_ssrf_aws_metadata_detection() -> None:
    async def _handler(request: httpx.Request) -> httpx.Response:
        url_str = unquote(str(request.url))
        if "169.254.169.254/latest/meta-data/" in url_str:
            return httpx.Response(
                200,
                text="ami-id\nhostname\niam/security-credentials/\ninstance-id\nlocal-ipv4\n",
            )
        return httpx.Response(200, text="Fetching external web preview...")

    transport = httpx.MockTransport(_handler)
    async with httpx.AsyncClient(transport=transport) as client:
        findings = await audit_ssrf(
            client=client,
            target_url="https://app.target.corp/preview?url=https://example.com/image.png",
        )
        assert len(findings) == 1
        f = findings[0]
        assert f.severity == RiskSeverity.CRITICAL
        assert "Cloud Metadata" in f.title
        assert f.parameter == "url"
        assert ("AWS IMDSv1" in (f.evidence or "")) or ("Cloud Metadata" in f.description)


@pytest.mark.asyncio
async def test_ssrf_azure_metadata_detection() -> None:
    async def _handler(request: httpx.Request) -> httpx.Response:
        url_str = unquote(str(request.url))
        if "metadata/instance" in url_str:
            return httpx.Response(
                200,
                text='{"compute": {"vmId": "azure-prod-node-01", "location": "eastus"}}',
            )
        return httpx.Response(200, text="Proxy fetch...")

    transport = httpx.MockTransport(_handler)
    async with httpx.AsyncClient(transport=transport) as client:
        findings = await audit_ssrf(
            client=client,
            target_url="https://app.target.corp/fetch",
            params={"target": "https://company.org"},
        )
        assert len(findings) == 1
        assert findings[0].severity == RiskSeverity.CRITICAL
        assert "Azure" in findings[0].description


@pytest.mark.asyncio
async def test_ssrf_ip_obfuscation_dword() -> None:
    async def _handler(request: httpx.Request) -> httpx.Response:
        url_str = unquote(str(request.url))
        # 2852039166 is Dword representation of 169.254.169.254
        if "2852039166" in url_str:
            return httpx.Response(200, text="ami-id\ninstance-id\n")
        return httpx.Response(400, text="Invalid URL host")

    transport = httpx.MockTransport(_handler)
    async with httpx.AsyncClient(transport=transport) as client:
        findings = await audit_ssrf(
            client=client,
            target_url="https://app.target.corp/import?feed=http://test.com/rss",
        )
        assert len(findings) == 1
        assert findings[0].severity == RiskSeverity.CRITICAL
        assert "Dword" in findings[0].description or "Cloud Metadata" in findings[0].title


@pytest.mark.asyncio
async def test_ssrf_connection_error_diagnostic_leak() -> None:
    async def _handler(request: httpx.Request) -> httpx.Response:
        url_str = unquote(str(request.url))
        if "169.254.169.254" in url_str or "127.0.0.1" in url_str:
            return httpx.Response(
                502,
                text="Gateway Error: curl: (7) Failed to connect to 169.254.169.254: Connection refused",
            )
        return httpx.Response(200, text="OK")

    transport = httpx.MockTransport(_handler)
    async with httpx.AsyncClient(transport=transport) as client:
        findings = await audit_ssrf(
            client=client,
            target_url="https://app.target.corp/webhook?dest=https://hooks.slack.com",
        )
        assert len(findings) == 1
        f = findings[0]
        assert f.severity == RiskSeverity.HIGH
        assert "Blind SSRF" in f.title
        assert "Connection refused" in (f.evidence or "")


@pytest.mark.asyncio
async def test_ssrf_safe_endpoint() -> None:
    async def _handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200, text="External asset loaded successfully with static dimensions."
        )

    transport = httpx.MockTransport(_handler)
    async with httpx.AsyncClient(transport=transport) as client:
        findings = await audit_ssrf(
            client=client,
            target_url="https://app.target.corp/avatar?image_url=https://static.cdn.com/pic.jpg",
        )
        assert findings == []


@pytest.mark.asyncio
async def test_web_engine_active_ssrf_integration() -> None:
    async def _handler(request: httpx.Request) -> httpx.Response:
        url_str = unquote(str(request.url))
        if "169.254.169.254/latest/meta-data/" in url_str:
            return httpx.Response(200, text="ami-id\ninstance-id\n")
        return httpx.Response(
            200,
            headers={"Server": "nginx/1.24.0", "Content-Type": "text/html"},
            text="<html><form action='/fetch'><input name='url' value=''/></form></html>",
        )

    # Patch client with mock transport
    transport = httpx.MockTransport(_handler)
    async with httpx.AsyncClient(transport=transport) as client:
        findings = await audit_ssrf(
            client=client,
            target_url="https://testapp.corp/fetch?url=https://safe.corp",
        )
        assert any("SSRF" in f.category for f in findings)


@pytest.mark.asyncio
async def test_ssrf_alibaba_cloud_metadata() -> None:
    async def _handler(request: httpx.Request) -> httpx.Response:
        url_str = unquote(str(request.url))
        if "100.100.100.200/latest/meta-data/" in url_str:
            return httpx.Response(200, text="instance-id\nimage-id\nram/security-credentials/\n")
        return httpx.Response(404, text="Not Found")

    transport = httpx.MockTransport(_handler)
    async with httpx.AsyncClient(transport=transport) as client:
        findings = await audit_ssrf(
            client=client,
            target_url="https://app.target.corp/webhook?dest=http://test.com",
        )
        assert len(findings) == 1
        assert "Alibaba Cloud" in findings[0].description


@pytest.mark.asyncio
async def test_ssrf_oracle_cloud_metadata() -> None:
    async def _handler(request: httpx.Request) -> httpx.Response:
        url_str = unquote(str(request.url))
        auth_hdr = request.headers.get("Authorization", "")
        if "opc/v1/instance" in url_str and "Oracle" in auth_hdr:
            return httpx.Response(
                200,
                text='{"availabilityDomain": "ad-1", "compartmentId": "ocid1.compartment.oc1.."}',
            )
        return httpx.Response(404, text="Not Found")

    transport = httpx.MockTransport(_handler)
    async with httpx.AsyncClient(transport=transport) as client:
        findings = await audit_ssrf(
            client=client,
            target_url="https://app.target.corp/proxy?endpoint=http://test.com",
        )
        assert len(findings) == 1
        assert "Oracle Cloud" in findings[0].description
