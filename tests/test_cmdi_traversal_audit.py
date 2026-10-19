"""
Tests for OS Command Injection (CMDi) and Path Traversal / LFI Auditors.
"""

from __future__ import annotations

import httpx
import pytest

from netspecter.core.models import RiskSeverity
from netspecter.web.cmdi_audit import audit_cmdi
from netspecter.web.traversal_audit import audit_path_traversal


@pytest.mark.asyncio
async def test_audit_cmdi_vulnerable() -> None:
    async def _handler(request: httpx.Request) -> httpx.Response:
        from urllib.parse import unquote_plus

        url_str = unquote_plus(str(request.url))
        if "echo nscm_" in url_str:
            # Server improperly executes command and outputs canary
            from urllib.parse import parse_qs, urlparse

            qs = parse_qs(urlparse(url_str).query)
            ip_val = qs.get("ip", [""])[0]
            # Simulate shell output where canary executed
            token = ip_val.split("echo ")[1]
            return httpx.Response(200, text=f"PING 127.0.0.1\n{token}\n")
        return httpx.Response(200, text="PING 127.0.0.1 (56 bytes)")

    transport = httpx.MockTransport(_handler)
    async with httpx.AsyncClient(transport=transport) as client:
        findings = await audit_cmdi(client, "https://example.com/ping?ip=127.0.0.1")
        assert len(findings) == 1
        f = findings[0]
        assert f.severity == RiskSeverity.CRITICAL
        assert "OS Command Injection" in f.title
        assert f.parameter == "ip"
        assert f.cwe_id == "CWE-78"


@pytest.mark.asyncio
async def test_audit_path_traversal_vulnerable() -> None:
    async def _handler(request: httpx.Request) -> httpx.Response:
        from urllib.parse import unquote

        url_str = unquote(str(request.url))
        if "etc/passwd" in url_str or "etc%2fpasswd" in url_str:
            return httpx.Response(
                200,
                text="root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n",
            )
        return httpx.Response(200, text="Document content: privacy policy")

    transport = httpx.MockTransport(_handler)
    async with httpx.AsyncClient(transport=transport) as client:
        findings = await audit_path_traversal(client, "https://example.com/view?file=privacy.txt")
        assert len(findings) == 1
        f = findings[0]
        assert f.severity == RiskSeverity.CRITICAL
        assert "Path Traversal" in f.title
        assert f.parameter == "file"
        assert f.cwe_id == "CWE-22"


@pytest.mark.asyncio
async def test_audit_path_traversal_safe() -> None:
    async def _handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(404, text="File not found")

    transport = httpx.MockTransport(_handler)
    async with httpx.AsyncClient(transport=transport) as client:
        findings = await audit_path_traversal(client, "https://example.com/view?file=privacy.txt")
        assert len(findings) == 0


@pytest.mark.asyncio
async def test_audit_cmdi_arithmetic_eval() -> None:
    async def _handler(request: httpx.Request) -> httpx.Response:
        from urllib.parse import unquote_plus

        url_str = unquote_plus(str(request.url))
        if "$((731+429))" in url_str:
            return httpx.Response(200, text="Result: 1160 calculated")
        return httpx.Response(200, text="Result: default")

    transport = httpx.MockTransport(_handler)
    async with httpx.AsyncClient(transport=transport) as client:
        findings = await audit_cmdi(client, "https://example.com/calc?num=10")
        assert len(findings) == 1
        assert "Arithmetic" in findings[0].title


@pytest.mark.asyncio
async def test_audit_php_filter_lfi() -> None:
    async def _handler(request: httpx.Request) -> httpx.Response:
        from urllib.parse import unquote_plus

        url_str = unquote_plus(str(request.url))
        if "php://filter" in url_str:
            # Return base64 encoded <?php
            return httpx.Response(200, text="Output: PD9waHAKZWNobyAnSGVsbG8nOwo=")
        return httpx.Response(200, text="Normal page")

    transport = httpx.MockTransport(_handler)
    async with httpx.AsyncClient(transport=transport) as client:
        findings = await audit_path_traversal(client, "https://example.com/index.php?page=home")
        assert len(findings) == 1
        assert "PHP Stream Wrapper" in findings[0].title
