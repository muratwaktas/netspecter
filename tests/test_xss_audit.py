"""
Tests for Context-Aware Cross-Site Scripting (XSS) Auditor.
Validates reflected parameter detection, context breakout checking, and DOM XSS analysis.
"""

from __future__ import annotations

import httpx
import pytest

from netspecter.core.models import RiskSeverity
from netspecter.web.xss_audit import audit_reflected_xss, audit_xss, detect_dom_xss


def test_detect_dom_xss_vulnerable() -> None:
    html = """
    <html>
      <head><title>App</title></head>
      <body>
        <div id="target"></div>
        <script>
          const query = location.search;
          document.getElementById('target').innerHTML = query;
        </script>
      </body>
    </html>
    """
    findings = detect_dom_xss(html, "https://example.com/app")
    assert len(findings) == 1
    f = findings[0]
    assert f.severity == RiskSeverity.MEDIUM
    assert f.evidence is not None
    assert "location.search" in f.evidence
    assert ".innerHTML" in f.evidence


def test_detect_dom_xss_safe() -> None:
    html = """
    <html>
      <head><title>Safe App</title></head>
      <body>
        <script>
          console.log("Safe script without DOM sources flowing to sinks");
        </script>
      </body>
    </html>
    """
    findings = detect_dom_xss(html, "https://example.com/safe")
    assert len(findings) == 0


@pytest.mark.asyncio
async def test_audit_reflected_xss_vulnerable() -> None:
    async def _handler(request: httpx.Request) -> httpx.Response:
        url_str = str(request.url)
        # If breakout probe received, reflect it unescaped
        if "<xss_tag>" in url_str or "nsxss" in url_str:
            from urllib.parse import parse_qs, urlparse

            qs = parse_qs(urlparse(url_str).query)
            q_val = qs.get("q", [""])[0]
            return httpx.Response(200, text=f"<html>Search results for: {q_val}</html>")
        return httpx.Response(200, text="<html>Normal Page</html>")

    transport = httpx.MockTransport(_handler)
    async with httpx.AsyncClient(transport=transport) as client:
        findings = await audit_reflected_xss(client, "https://example.com/search?q=test")
        assert len(findings) == 1
        f = findings[0]
        assert f.severity == RiskSeverity.HIGH
        assert "Reflected Cross-Site Scripting" in f.title
        assert f.parameter == "q"


@pytest.mark.asyncio
async def test_audit_reflected_xss_properly_encoded() -> None:
    async def _handler(request: httpx.Request) -> httpx.Response:
        import html

        url_str = str(request.url)
        from urllib.parse import parse_qs, urlparse

        qs = parse_qs(urlparse(url_str).query)
        q_val = qs.get("q", [""])[0]
        # Properly HTML-encode reflection
        safe_val = html.escape(q_val)
        return httpx.Response(200, text=f"<html>Search: {safe_val}</html>")

    transport = httpx.MockTransport(_handler)
    async with httpx.AsyncClient(transport=transport) as client:
        findings = await audit_reflected_xss(client, "https://example.com/search?q=test")
        # Since <xss_tag> is sanitized to &lt;xss_tag&gt;, no unencoded vulnerability is reported
        assert len(findings) == 0


@pytest.mark.asyncio
async def test_audit_xss_coordinator() -> None:
    async def _handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="<html>No reflection</html>")

    html_with_dom_xss = """
    <script>
      const hash = location.hash;
      document.write(hash);
    </script>
    """
    transport = httpx.MockTransport(_handler)
    async with httpx.AsyncClient(transport=transport) as client:
        findings = await audit_xss(
            client,
            "https://example.com/page?id=123",
            response_body=html_with_dom_xss,
        )
        assert len(findings) >= 1
        assert any("DOM-Based" in f.title for f in findings)


def test_detect_insecure_postmessage() -> None:
    html = """
    <html>
      <head><title>Messaging</title></head>
      <body>
        <script>
          window.addEventListener('message', function(e) {
            eval(e.data);
          });
        </script>
      </body>
    </html>
    """
    findings = detect_dom_xss(html, "https://example.com/msg")
    assert len(findings) >= 1
    assert any("postMessage" in f.title for f in findings)


@pytest.mark.asyncio
async def test_audit_javascript_pseudoprotocol() -> None:
    async def _handler(request: httpx.Request) -> httpx.Response:
        from urllib.parse import parse_qs, urlparse

        qs = parse_qs(urlparse(str(request.url)).query)
        redir = qs.get("redirect", [""])[0]
        return httpx.Response(200, text=f"<a href='{redir}'>Click to continue</a>")

    transport = httpx.MockTransport(_handler)
    async with httpx.AsyncClient(transport=transport) as client:
        findings = await audit_reflected_xss(client, "https://example.com/auth?redirect=home")
        assert any("Pseudoprotocol" in f.title for f in findings)
