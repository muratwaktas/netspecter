"""
Tests for NetSpecter Active XML External Entity (XXE) Auditor.
Validates parameter-based XXE, direct body POST probing, file disclosures (/etc/passwd, win.ini),
entity expansion canary evaluation, and parser diagnostic leak detection.
"""

from __future__ import annotations

from urllib.parse import unquote

import httpx
import pytest

from netspecter.core.models import RiskSeverity
from netspecter.web.xxe_audit import XXE_CANARY_TOKEN, audit_xxe


@pytest.mark.asyncio
async def test_xxe_parameter_unix_passwd_disclosure() -> None:
    async def _handler(request: httpx.Request) -> httpx.Response:
        url_str = unquote(str(request.url))
        if "file:///etc/passwd" in url_str or "<!ENTITY xxe" in url_str:
            return httpx.Response(
                200,
                headers={"Content-Type": "application/xml"},
                text="<response><status>ok</status><output>root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin</output></response>",
            )
        return httpx.Response(200, text="<response>Valid data</response>")

    transport = httpx.MockTransport(_handler)
    async with httpx.AsyncClient(transport=transport) as client:
        findings = await audit_xxe(
            client=client,
            target_url="https://app.target.corp/api/process?xml=%3Cdata%3E1%3C/data%3E",
        )
        assert len(findings) == 1
        f = findings[0]
        assert f.severity == RiskSeverity.CRITICAL
        assert "XXE" in f.title
        assert "Unix File Read" in (f.evidence or "")
        assert f.parameter == "xml"
        assert f.cwe_id == "CWE-611"
        assert ("root:x:0:0" in f.description) or ("root:x:0:0" in (f.evidence or ""))


@pytest.mark.asyncio
async def test_xxe_parameter_windows_winini_disclosure() -> None:
    async def _handler(request: httpx.Request) -> httpx.Response:
        url_str = unquote(str(request.url))
        if "win.ini" in url_str:
            return httpx.Response(
                200,
                text="<output>[extensions]\n[fonts]\n; for 16-bit app support</output>",
            )
        return httpx.Response(200, text="<output>OK</output>")

    transport = httpx.MockTransport(_handler)
    async with httpx.AsyncClient(transport=transport) as client:
        findings = await audit_xxe(
            client=client,
            target_url="https://app.target.corp/parse",
            params={"data": "<root></root>"},
        )
        assert len(findings) == 1
        f = findings[0]
        assert f.severity == RiskSeverity.CRITICAL
        assert "XXE" in f.title
        assert "Windows File Read" in (f.evidence or "")
        assert f.parameter == "data"


@pytest.mark.asyncio
async def test_xxe_in_memory_canary_expansion() -> None:
    async def _handler(request: httpx.Request) -> httpx.Response:
        url_str = unquote(str(request.url))
        if XXE_CANARY_TOKEN in url_str:
            return httpx.Response(
                200,
                text=f"<result>Parsed entity: {XXE_CANARY_TOKEN}</result>",
            )
        return httpx.Response(200, text="<result>Normal</result>")

    transport = httpx.MockTransport(_handler)
    async with httpx.AsyncClient(transport=transport) as client:
        findings = await audit_xxe(
            client=client,
            target_url="https://app.target.corp/service/xml?payload=sample",
        )
        assert len(findings) == 1
        f = findings[0]
        assert f.severity == RiskSeverity.HIGH
        assert "XXE" in f.title
        assert "Canary" in (f.evidence or "")


@pytest.mark.asyncio
async def test_xxe_direct_body_post_probing() -> None:
    async def _handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST":
            body = request.read().decode("utf-8", errors="ignore")
            if "file:///etc/passwd" in body:
                return httpx.Response(
                    200,
                    headers={"Content-Type": "application/xml"},
                    text="<soap:Envelope><soap:Body><user>root:x:0:0:root:/root:/bin/bash</user></soap:Body></soap:Envelope>",
                )
        return httpx.Response(200, text="<soap:Envelope></soap:Envelope>")

    transport = httpx.MockTransport(_handler)
    async with httpx.AsyncClient(transport=transport) as client:
        findings = await audit_xxe(
            client=client,
            target_url="https://app.target.corp/ws/UserService.asmx",
            response_body="<soap:Envelope xmlns:soap='http://schemas.xmlsoap.org/soap/envelope/'></soap:Envelope>",
        )
        assert len(findings) >= 1
        f = findings[0]
        assert f.severity == RiskSeverity.CRITICAL
        assert "Direct POST Body" in (f.parameter or "")


@pytest.mark.asyncio
async def test_xxe_parser_error_leak() -> None:
    async def _handler(request: httpx.Request) -> httpx.Response:
        url_str = unquote(str(request.url))
        if "<!DOCTYPE" in url_str:
            return httpx.Response(
                500,
                text="Fatal error: org.xml.sax.SAXParseException: DOCTYPE is not allowed when feature 'disallow-doctype-decl' is set.",
            )
        return httpx.Response(200, text="OK")

    transport = httpx.MockTransport(_handler)
    async with httpx.AsyncClient(transport=transport) as client:
        findings = await audit_xxe(
            client=client,
            target_url="https://app.target.corp/api/doc?xml=true",
        )
        assert len(findings) == 1
        f = findings[0]
        assert f.severity == RiskSeverity.MEDIUM
        assert "Parser Configuration Leak" in f.title
        assert "SAXParseException" in (f.evidence or "")


@pytest.mark.asyncio
async def test_xxe_safe_endpoint() -> None:
    async def _handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="Processed successfully without reflection.")

    transport = httpx.MockTransport(_handler)
    async with httpx.AsyncClient(transport=transport) as client:
        findings = await audit_xxe(
            client=client,
            target_url="https://app.target.corp/safe?xml=1",
        )
        assert findings == []


@pytest.mark.asyncio
async def test_xxe_xinclude_local_file_disclosure() -> None:
    async def _handler(request: httpx.Request) -> httpx.Response:
        url_str = unquote(str(request.url))
        if "XInclude" in url_str and "file:///etc/passwd" in url_str:
            return httpx.Response(200, text="<data>root:x:0:0:root:/root:/bin/bash</data>")
        return httpx.Response(200, text="<data>Default</data>")

    transport = httpx.MockTransport(_handler)
    async with httpx.AsyncClient(transport=transport) as client:
        findings = await audit_xxe(
            client=client,
            target_url="https://app.target.corp/api/doc?xml=sample",
        )
        assert len(findings) == 1
        assert "XInclude" in (findings[0].evidence or "")


@pytest.mark.asyncio
async def test_xxe_php_filter_base64_disclosure() -> None:
    async def _handler(request: httpx.Request) -> httpx.Response:
        url_str = unquote(str(request.url))
        if "php://filter" in url_str:
            # Base64 encoded /etc/passwd snippet ('root:x:0:0:root' -> 'cm9vdDp4OjA6MDpyb290')
            return httpx.Response(200, text="<data>cm9vdDp4OjA6MDpyb290Cg==</data>")
        return httpx.Response(200, text="<data>None</data>")

    transport = httpx.MockTransport(_handler)
    async with httpx.AsyncClient(transport=transport) as client:
        findings = await audit_xxe(
            client=client,
            target_url="https://app.target.corp/parse?payload=data",
        )
        assert len(findings) == 1
        assert "PHP Filter" in (findings[0].evidence or "")

