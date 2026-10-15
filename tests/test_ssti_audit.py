"""
Unit tests for NetSpecter SSTI Auditor & Classifier.
Tests detection of template expression evaluations (e.g. 7*7 -> 49)
and verifies immunity against raw literal reflection false positives.
"""

from __future__ import annotations

from urllib.parse import parse_qs, urlparse

import httpx
import pytest

from netspecter.core.models import RiskSeverity
from netspecter.web.ssti_audit import audit_ssti


@pytest.mark.asyncio
async def test_ssti_detection_evaluated_expression() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        parsed = urlparse(str(request.url))
        params = parse_qs(parsed.query)
        template_input = params.get("greeting", [""])[0]

        if template_input == "{{7*7}}":
            # Server dynamically evaluated template expression to 49
            return httpx.Response(200, text="<html><body>Welcome user 49!</body></html>")
        elif template_input == "${7*7}":
            return httpx.Response(200, text="<html><body>Welcome user 49!</body></html>")

        return httpx.Response(200, text="<html><body>Welcome user default!</body></html>")

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        findings = await audit_ssti(client, "https://app.target.com/profile?greeting=guest")

    assert len(findings) == 1
    f = findings[0]
    assert "Server-Side Template Injection" in f.category
    assert f.severity == RiskSeverity.CRITICAL
    assert "greeting" in f.title
    assert f.evidence is not None and "49" in f.evidence


@pytest.mark.asyncio
async def test_ssti_ignores_literal_raw_reflection() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        parsed = urlparse(str(request.url))
        params = parse_qs(parsed.query)
        val = params.get("q", [""])[0]
        # Literal reflection: returns input directly without evaluating
        return httpx.Response(200, text=f"Search results for: {val}")

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        findings = await audit_ssti(client, "https://app.target.com/search?q=test")

    # Raw reflection should not be flagged as SSTI
    assert len(findings) == 0
