"""
Unit tests for NetSpecter Prototype Pollution & Object Injection Auditor.
"""

from __future__ import annotations

import httpx
import pytest

from netspecter.web.prototype_pollution import (
    audit_endpoint_prototype_pollution,
    audit_json_keys,
    sanitize_json_object,
)


def test_audit_json_keys_detection() -> None:
    data = {
        "title": "Document",
        "author": {
            "name": "Admin",
            "__proto__": {
                "role": "superuser",
            },
        },
        "items": [
            1,
            2,
            {"constructor": {"prototype": {"polluted": True}}},
        ],
    }

    issues = audit_json_keys(data)
    assert len(issues) == 3

    keys_found = [i["key"] for i in issues]
    assert "__proto__" in keys_found
    assert "constructor" in keys_found
    assert "prototype" in keys_found

    paths = [i["path"] for i in issues]
    assert "$.author.__proto__" in paths


def test_sanitize_json_object() -> None:
    data = {
        "valid_field": 123,
        "__proto__": {"secret": "override"},
        "nested": {
            "allowed": True,
            "prototype": {"status": "bad"},
        },
        "list": [
            {"constructor": "ignored", "clean": "ok"},
        ],
    }

    clean = sanitize_json_object(data)
    assert "__proto__" not in clean
    assert clean["valid_field"] == 123
    assert "prototype" not in clean["nested"]
    assert clean["nested"]["allowed"] is True
    assert "constructor" not in clean["list"][0]
    assert clean["list"][0]["clean"] == "ok"


@pytest.mark.asyncio
async def test_audit_endpoint_prototype_pollution_mock() -> None:
    async def _handler(request: httpx.Request) -> httpx.Response:
        body = request.read().decode()
        if "__netspecter_canary__" in body:
            # Emulate vulnerable JSON reflection/merge
            return httpx.Response(
                status_code=200,
                text='{"status": "merged", "__netspecter_canary__": "probe_active_49"}',
            )
        return httpx.Response(status_code=200, text='{"status": "ok"}')

    transport = httpx.MockTransport(_handler)
    async with httpx.AsyncClient(transport=transport) as client:
        findings = await audit_endpoint_prototype_pollution(
            client, "https://api.local/v1/update-profile", method="POST"
        )
        assert len(findings) == 1
        f = findings[0]
        assert f.category == "Prototype Pollution"
        assert f.severity.value == "HIGH"
