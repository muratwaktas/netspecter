"""
Unit tests for NetSpecter Open Redirect Auditor & Safe URL Redirection Engine.
"""

from __future__ import annotations

import httpx
import pytest

from netspecter.web.redirect_audit import (
    CANARY_HOST,
    audit_open_redirect,
    is_safe_redirect_url,
)


def test_is_safe_redirect_relative_urls() -> None:
    safe, reason = is_safe_redirect_url("/dashboard/home")
    assert safe is True

    safe_sub, reason_sub = is_safe_redirect_url("/api/v1/auth/callback?code=123")
    assert safe_sub is True

    # Relative without slash
    safe_rel, _ = is_safe_redirect_url("profile/settings")
    assert safe_rel is True


def test_is_safe_redirect_evasion_attempts() -> None:
    # Protocol-relative
    safe, _ = is_safe_redirect_url("//evil.com")
    assert safe is False

    # Backslash variations
    assert is_safe_redirect_url("/\\evil.com")[0] is False
    assert is_safe_redirect_url("/\\\\evil.com")[0] is False
    assert is_safe_redirect_url("\\\\evil.com")[0] is False

    # Encoded characters
    assert is_safe_redirect_url("/%5cevil.com")[0] is False
    assert is_safe_redirect_url("/%00evil.com")[0] is False
    assert is_safe_redirect_url("/%0d%0aevil.com")[0] is False

    # Dangerous schemes
    assert is_safe_redirect_url("javascript:alert(document.domain)")[0] is False
    assert is_safe_redirect_url("data:text/html,<script>alert(1)</script>")[0] is False
    assert is_safe_redirect_url("vbscript:msgbox(1)")[0] is False


def test_is_safe_redirect_hostname_whitelisting() -> None:
    allowed = ["example.com", "*.trusted.org"]

    # Exact allowed
    assert is_safe_redirect_url("https://example.com/login", allowed_hosts=allowed)[0] is True

    # Subdomain allowed via wildcard
    assert is_safe_redirect_url("https://sub.trusted.org/welcome", allowed_hosts=allowed)[0] is True

    # Disallowed external domain
    safe, reason = is_safe_redirect_url("https://evil.com/phish", allowed_hosts=allowed)
    assert safe is False
    assert "not in allowed hosts" in reason

    # Unanchored suffix attack (evil-example.com or example.com.evil.com)
    assert is_safe_redirect_url("https://evil-example.com", allowed_hosts=allowed)[0] is False
    assert (
        is_safe_redirect_url("https://example.com.attacker.com", allowed_hosts=allowed)[0] is False
    )


@pytest.mark.asyncio
async def test_audit_open_redirect_mock() -> None:
    async def _handler(request: httpx.Request) -> httpx.Response:
        url_str = str(request.url)
        if "redirect=" in url_str and CANARY_HOST in url_str:
            # Emulate vulnerable 302 redirect reflecting param into Location
            return httpx.Response(
                status_code=302,
                headers={"Location": f"https://{CANARY_HOST}/test"},
            )
        return httpx.Response(status_code=200, text="OK")

    transport = httpx.MockTransport(_handler)
    async with httpx.AsyncClient(transport=transport) as client:
        findings = await audit_open_redirect(
            client,
            "https://target.local/login?redirect=prev",
            params=["redirect"],
        )
        assert len(findings) == 1
        finding = findings[0]
        assert finding.category == "Open Redirect"
        assert "Open Redirect via Parameter 'redirect'" in finding.title
        assert finding.severity.value == "MEDIUM"
