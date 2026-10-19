"""
Tests for NetSpecter API Mass Assignment & Parameter Pollution Audit.
"""

from __future__ import annotations

import httpx
import pytest

from netspecter.core.models import RiskSeverity
from netspecter.web.mass_assignment_audit import (
    audit_mass_assignment,
    inspect_schema_for_mass_assignment,
)


def test_inspect_schema_for_mass_assignment() -> None:
    schema = {
        "properties": {
            "username": {"type": "string"},
            "email": {"type": "string"},
            "is_admin": {"type": "boolean"},
            "role": {"type": "string"},
        }
    }
    keys = inspect_schema_for_mass_assignment(schema)
    assert "is_admin" in keys
    assert "role" in keys


@pytest.mark.asyncio
async def test_audit_mass_assignment_reflected_privilege() -> None:
    async def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST":
            # Server improperly echoes elevated role back into created user object
            return httpx.Response(
                201,
                json={
                    "id": 101,
                    "email": "audit_probe@example.internal",
                    "role": "admin",
                    "is_admin": True,
                },
                headers={"Content-Type": "application/json"},
            )
        return httpx.Response(200, json={})

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        findings = await audit_mass_assignment(client, "https://api.example.com/api/v1/user")
        assert len(findings) >= 1
        assert any(f.severity == RiskSeverity.HIGH for f in findings)
        assert any("CWE-915" in (f.cwe_id or "") for f in findings)


@pytest.mark.asyncio
async def test_audit_mass_assignment_hpp_detection() -> None:
    async def handler(request: httpx.Request) -> httpx.Response:
        url_str = str(request.url)
        if "role=user&role=admin" in url_str:
            # Backend takes second parameter: role: "admin"
            return httpx.Response(
                200,
                text='{"status":"ok","role":"admin"}',
                headers={"Content-Type": "application/json"},
            )
        return httpx.Response(200, json={})

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        findings = await audit_mass_assignment(client, "https://api.example.com/api/profile")
        hpp_findings = [f for f in findings if "CWE-235" in (f.cwe_id or "")]
        assert len(hpp_findings) >= 1
        assert hpp_findings[0].severity == RiskSeverity.MEDIUM
