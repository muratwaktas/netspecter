"""
Tests for Web Security, Headers, and Cookie Auditing.
"""

import httpx
import pytest

from netspecter.core.models import RiskSeverity, WebFinding
from netspecter.web.cookies import audit_cookies
from netspecter.web.disclosure import audit_information_disclosure
from netspecter.web.engine import _safe_probe, audit_web_target, detect_tech_stack
from netspecter.web.headers import audit_security_headers


def test_audit_security_headers_missing():
    # Response with no security headers
    resp = httpx.Response(
        status_code=200,
        headers={"Server": "nginx/1.24.0", "Content-Type": "text/html"},
        request=httpx.Request("GET", "https://example.com"),
    )

    header_audits, findings = audit_security_headers(resp, "https://example.com")

    # Should report missing CSP, HSTS, XFO, etc.
    assert len(header_audits) >= 6
    missing_names = [f.title for f in findings]
    assert any("Strict-Transport-Security" in t for t in missing_names)
    assert any("Content-Security-Policy" in t for t in missing_names)
    assert any("X-Frame-Options" in t for t in missing_names)
    # Server banner disclosure finding
    assert any("Server" in t for t in missing_names)


def test_audit_security_headers_present():
    # Response with hardened headers
    headers = {
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
        "Content-Security-Policy": "default-src 'self'",
        "X-Frame-Options": "DENY",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
        "Permissions-Policy": "geolocation=()",
    }
    resp = httpx.Response(
        status_code=200,
        headers=headers,
        request=httpx.Request("GET", "https://example.com"),
    )

    header_audits, findings = audit_security_headers(resp, "https://example.com")
    # All security headers present, no missing header findings
    assert all(h.present for h in header_audits)
    assert len(findings) == 0


def test_audit_cookies():
    # Response with insecure cookie
    resp = httpx.Response(
        status_code=200,
        headers=[("Set-Cookie", "session_id=abc12345; Path=/")],
        request=httpx.Request("GET", "https://example.com"),
    )

    cookie_audits, findings = audit_cookies(resp, "https://example.com")
    assert len(cookie_audits) == 1
    c = cookie_audits[0]
    assert c.name == "session_id"
    assert not c.secure
    assert not c.httponly
    assert "Missing 'Secure' flag" in c.issues
    assert "Missing 'HttpOnly' flag" in c.issues
    assert len(findings) == 1
    assert findings[0].severity == RiskSeverity.MEDIUM


def test_detect_tech_stack():
    headers = {"server": "Apache/2.4.52", "x-powered-by": "PHP/8.2"}
    body = "<html><div id='root'></div><script src='react.js'></script></html>"

    tech = detect_tech_stack(headers, body)
    assert any("Apache" in t for t in tech)
    assert any("PHP" in t for t in tech)
    assert any("React" in t for t in tech)




@pytest.mark.asyncio
async def test_audit_information_disclosure_mock() -> None:
    async def _handler(request: httpx.Request) -> httpx.Response:
        url_str = str(request.url)
        if "/.git/HEAD" in url_str:
            return httpx.Response(200, text="ref: refs/heads/main\n")
        if "/.env.local" in url_str:
            return httpx.Response(200, text="DATABASE_URL=postgres://...\nSECRET=xyz\n")
        if "/swagger.json" in url_str:
            return httpx.Response(200, text='{"swagger": "2.0", "paths": {}}')
        return httpx.Response(404, text="Not Found")

    transport = httpx.MockTransport(_handler)
    async with httpx.AsyncClient(transport=transport) as client:
        findings = await audit_information_disclosure(client, "https://example.com")
        assert len(findings) >= 3
        titles = [f.title for f in findings]
        assert any(".git/HEAD" in t for t in titles)
        assert any(".env.local" in t for t in titles)
        assert any("Swagger" in t for t in titles)


@pytest.mark.asyncio
async def test_safe_probe_timeout_guard():
    """Verify that a probe that hangs/exceeds timeout is cancelled and returns empty list cleanly."""
    import asyncio

    async def _hanging_probe() -> list[WebFinding]:
        await asyncio.sleep(5.0)
        return [WebFinding(title="Should Never Arrive", severity=RiskSeverity.HIGH)]

    results = await _safe_probe("HangingProbe", _hanging_probe(), max_timeout=0.05)
    assert results == []


@pytest.mark.asyncio
async def test_safe_probe_exception_resilience():
    """Verify that a probe raising arbitrary exceptions is caught without crashing the engine."""
    async def _failing_probe() -> list[WebFinding]:
        raise RuntimeError("Unexpected probe crash")

    results = await _safe_probe("FailingProbe", _failing_probe(), max_timeout=1.0)
    assert results == []


@pytest.mark.asyncio
async def test_audit_web_target_unreachable_fast_exit():
    """Verify that if an endpoint fails to connect, audit_web_target exits quickly with status_code=0."""
    def _dead_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectTimeout("Port closed or dropped")

    dead_transport = httpx.MockTransport(_dead_handler)
    # Using a non-existent port URL with mock transport inside engine
    # We can test audit_web_target directly with low timeout
    rep = await audit_web_target(
        "http://nonexistent-host-999.invalid:9999",
        timeout=0.1,
        retries=0,
    )
    assert rep.status_code == 0
    assert "Connection failed" in (rep.server_banner or "")


