"""
Unit tests for NetSpecter GraphQL Security Auditor.
Uses httpx.MockTransport to test introspection detection, array batching,
and schema suggestion leakage.
"""

from __future__ import annotations

import json

import httpx
import pytest

from netspecter.core.models import RiskSeverity
from netspecter.web.graphql_audit import audit_graphql_endpoint


@pytest.mark.asyncio
async def test_graphql_introspection_enabled() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        query = str(body.get("query", ""))

        if "__typename" in query:
            return httpx.Response(200, json={"data": {"__typename": "Query"}})

        if "__schema" in query:
            return httpx.Response(
                200,
                json={
                    "data": {
                        "__schema": {
                            "queryType": {"name": "Query"},
                            "types": [
                                {"name": "Query"},
                                {"name": "User"},
                                {"name": "Account"},
                                {"name": "Payment"},
                            ],
                        }
                    }
                },
            )

        return httpx.Response(200, json={"data": {}})

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        findings = await audit_graphql_endpoint(
            client, "https://api.target.com", custom_path="/graphql"
        )

    assert len(findings) >= 1
    intro_findings = [f for f in findings if "Introspection" in f.title]
    assert len(intro_findings) == 1
    assert intro_findings[0].severity == RiskSeverity.MEDIUM
    assert "4 types" in intro_findings[0].description


@pytest.mark.asyncio
async def test_graphql_batching_and_suggestions() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        content = request.content.decode("utf-8")
        if content.startswith("["):
            # Array batching
            return httpx.Response(
                200, json=[{"data": {"__typename": "Query"}}, {"data": {"__typename": "Query"}}]
            )
        elif "__netspecterCanary" in content:
            return httpx.Response(
                400, text='Cannot query field "__netspecterCanary". Did you mean "userProfile"?'
            )
        elif "__typename" in content:
            return httpx.Response(200, json={"data": {"__typename": "Query"}})

        return httpx.Response(200, json={"data": {}})

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        findings = await audit_graphql_endpoint(
            client, "https://api.target.com", custom_path="/graphql"
        )

    assert any("Batching Allowed" in f.title for f in findings)
    assert any("Suggestion Leakage" in f.title for f in findings)
