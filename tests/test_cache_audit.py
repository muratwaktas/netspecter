"""
Tests for NetSpecter Enterprise Web Cache Poisoning & Deception (WCD) Auditor.
Validates unkeyed header reflection, persistent 2-phase cache poisoning, and web cache deception.
"""

from __future__ import annotations

import httpx
import pytest

from netspecter.core.models import RiskSeverity
from netspecter.web.cache_audit import audit_cache_poisoning


@pytest.mark.asyncio
async def test_persistent_cache_poisoning_detection() -> None:
    poisoned_state = {"poisoned": False, "canary": ""}

    async def _handler(request: httpx.Request) -> httpx.Response:
        xfh = request.headers.get("x-forwarded-host")
        if xfh:
            poisoned_state["poisoned"] = True
            poisoned_state["canary"] = xfh
            return httpx.Response(
                200,
                headers={"X-Cache": "MISS", "Content-Type": "text/html"},
                text=f"<html><script src='https://{xfh}/static/bundle.js'></script></html>",
            )

        # Subsequent clean request without header
        if poisoned_state["poisoned"]:
            # Reverse proxy serves cached poisoned response!
            return httpx.Response(
                200,
                headers={
                    "X-Cache": "HIT",
                    "CF-Cache-Status": "HIT",
                    "Age": "12",
                    "Content-Type": "text/html",
                },
                text=f"<html><script src='https://{poisoned_state['canary']}/static/bundle.js'></script></html>",
            )

        return httpx.Response(
            200, headers={"Content-Type": "text/html"}, text="<html>Clean page</html>"
        )

    transport = httpx.MockTransport(_handler)
    async with httpx.AsyncClient(transport=transport) as client:
        findings = await audit_cache_poisoning(
            client=client,
            target_url="https://portal.target.corp/home",
            test_deception=False,
        )

        assert len(findings) == 1
        f = findings[0]
        assert f.severity == RiskSeverity.CRITICAL
        assert "Persistent Web Cache Poisoning" in f.title
        assert f.parameter == "X-Forwarded-Host"
        assert f.cwe_id == "CWE-444"
        assert "Cache Headers" in (f.evidence or "")


@pytest.mark.asyncio
async def test_unkeyed_header_reflection_without_cache() -> None:
    async def _handler(request: httpx.Request) -> httpx.Response:
        x_orig = request.headers.get("x-original-url")
        if x_orig:
            # Reflected in body but clean requests are not cached
            return httpx.Response(
                200,
                headers={"Content-Type": "text/html", "Cache-Control": "no-store"},
                text=f"<div>Base path override: {x_orig}</div>",
            )
        return httpx.Response(
            200, headers={"Content-Type": "text/html"}, text="<div>Default page</div>"
        )

    transport = httpx.MockTransport(_handler)
    async with httpx.AsyncClient(transport=transport) as client:
        findings = await audit_cache_poisoning(
            client=client,
            target_url="https://portal.target.corp/login",
            test_deception=False,
        )

        assert len(findings) == 1
        f = findings[0]
        assert f.severity == RiskSeverity.HIGH
        assert "Unkeyed Header Reflection" in f.title
        assert f.parameter == "X-Original-URL"


@pytest.mark.asyncio
async def test_web_cache_deception_wcd_detection() -> None:
    async def _handler(request: httpx.Request) -> httpx.Response:
        url_str = str(request.url)
        if url_str.endswith("/static_resource.js") or url_str.endswith(".css"):
            # Server incorrectly executes dynamic endpoint despite static extension
            # and returns user profile with public cacheability
            return httpx.Response(
                200,
                headers={
                    "Content-Type": "application/json",
                    "Cache-Control": "public, max-age=86400",
                    "X-Cache": "HIT",
                },
                text='{"user_id": 4901, "email": "victim@corp.com", "auth_token": "sec_tok_99182"}',
            )
        return httpx.Response(200, text="OK")

    transport = httpx.MockTransport(_handler)
    async with httpx.AsyncClient(transport=transport) as client:
        findings = await audit_cache_poisoning(
            client=client,
            target_url="https://portal.target.corp/api/v1/user/profile",
            test_deception=True,
        )

        assert len(findings) >= 1
        wcd = next(f for f in findings if f.category == "Web Cache Deception")
        assert wcd.severity == RiskSeverity.HIGH
        assert "Web Cache Deception" in wcd.title
        assert wcd.cwe_id == "CWE-524"
        assert "static_resource.js" in (wcd.parameter or "")


@pytest.mark.asyncio
async def test_cache_safe_endpoint() -> None:
    async def _handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"Cache-Control": "private, no-store", "Content-Type": "text/html"},
            text="<html>Strict no-cache secured portal</html>",
        )

    transport = httpx.MockTransport(_handler)
    async with httpx.AsyncClient(transport=transport) as client:
        findings = await audit_cache_poisoning(
            client=client,
            target_url="https://hardened.corp/secure",
            test_deception=True,
        )

        assert findings == []
