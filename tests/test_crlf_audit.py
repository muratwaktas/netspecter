"""
Unit tests for NetSpecter CRLF Injection & HTTP Response Splitting Auditor.
Tests header injection detection when user inputs split HTTP headers.
"""

from __future__ import annotations

from urllib.parse import parse_qs, urlparse

import httpx
import pytest

from netspecter.core.models import RiskSeverity
from netspecter.web.crlf_audit import audit_crlf_injection


@pytest.mark.asyncio
async def test_crlf_injection_detected() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        parsed = urlparse(str(request.url))
        params = parse_qs(parsed.query)
        redirect_val = params.get("redirect", [""])[0]

        headers: dict[str, str] = {"Location": redirect_val}

        # Simulate vulnerable web server that splits headers on CRLF
        if "%0d%0a" in redirect_val.lower() or "\r\n" in redirect_val:
            headers["X-NetSpecter-Canary"] = "injected"

        return httpx.Response(302, headers=headers)

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        findings = await audit_crlf_injection(
            client,
            "https://app.target.com/login?redirect=https://app.target.com/home",
        )

    assert len(findings) >= 1
    f = findings[0]
    assert "CRLF" in f.category
    assert f.severity == RiskSeverity.HIGH
    assert "redirect" in f.title
    assert f.evidence is not None and "x-netspecter-canary" in f.evidence.lower()


@pytest.mark.asyncio
async def test_crlf_injection_secure_endpoint() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        # Secure endpoint sanitizes Location header
        return httpx.Response(302, headers={"Location": "/safe-dashboard"})

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        findings = await audit_crlf_injection(
            client,
            "https://app.target.com/login?redirect=https://app.target.com/home",
        )

    assert len(findings) == 0
