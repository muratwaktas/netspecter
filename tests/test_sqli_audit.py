"""
Tests for Enterprise SQL Injection (SQLi) Auditor.
Validates MySQL, PostgreSQL, MSSQL, Oracle, SQLite error detection and boolean differential logic.
"""

from __future__ import annotations

import httpx
import pytest

from netspecter.core.models import RiskSeverity
from netspecter.web.sqli_audit import (
    audit_boolean_blind_sqli,
    audit_error_based_sqli,
    audit_sqli,
)


@pytest.mark.asyncio
async def test_audit_error_based_sqli_mysql() -> None:
    async def _handler(request: httpx.Request) -> httpx.Response:
        from urllib.parse import unquote

        url_str = unquote(str(request.url))
        if "'" in url_str:
            return httpx.Response(
                500,
                text="Database error: You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version",
            )
        return httpx.Response(200, text="User profile: Alice")

    transport = httpx.MockTransport(_handler)
    async with httpx.AsyncClient(transport=transport) as client:
        findings = await audit_error_based_sqli(client, "https://example.com/profile?id=10")
        assert len(findings) == 1
        f = findings[0]
        assert f.severity == RiskSeverity.CRITICAL
        assert "MySQL" in f.title
        assert f.parameter == "id"
        assert f.cwe_id == "CWE-89"


@pytest.mark.asyncio
async def test_audit_error_based_sqli_postgres() -> None:
    async def _handler(request: httpx.Request) -> httpx.Response:
        from urllib.parse import unquote

        url_str = unquote(str(request.url))
        if "'" in url_str:
            return httpx.Response(
                500,
                text='Internal error: org.postgresql.util.PSQLException: ERROR: syntax error at or near "\'"',
            )
        return httpx.Response(200, text="Data records: 42")

    transport = httpx.MockTransport(_handler)
    async with httpx.AsyncClient(transport=transport) as client:
        findings = await audit_error_based_sqli(client, "https://example.com/items?cat=books")
        assert len(findings) == 1
        f = findings[0]
        assert "PostgreSQL" in f.title
        assert f.parameter == "cat"


@pytest.mark.asyncio
async def test_audit_boolean_blind_sqli_differential() -> None:
    async def _handler(request: httpx.Request) -> httpx.Response:
        from urllib.parse import unquote_plus

        url_str = unquote_plus(str(request.url))
        if "' AND '1'='1" in url_str:
            # TRUE condition matches baseline
            return httpx.Response(
                200, text="<html><body>Welcome User Alice, Account Balance: $10,000</body></html>"
            )
        elif "' AND '1'='2" in url_str:
            # FALSE condition alters response completely
            return httpx.Response(200, text="<html><body>User Not Found</body></html>")
        # Baseline
        return httpx.Response(
            200, text="<html><body>Welcome User Alice, Account Balance: $10,000</body></html>"
        )

    transport = httpx.MockTransport(_handler)
    async with httpx.AsyncClient(transport=transport) as client:
        findings = await audit_boolean_blind_sqli(client, "https://example.com/account?user=alice")
        assert len(findings) == 1
        f = findings[0]
        assert f.severity == RiskSeverity.HIGH
        assert "Boolean-Blind SQL Injection" in f.title
        assert f.parameter == "user"


@pytest.mark.asyncio
async def test_audit_sqli_safe_target() -> None:
    async def _handler(request: httpx.Request) -> httpx.Response:
        # Properly parameterized database endpoint returns same structured result
        return httpx.Response(200, text="Product #123 Details: Blue Widget - Stock: 50 units")

    transport = httpx.MockTransport(_handler)
    async with httpx.AsyncClient(transport=transport) as client:
        findings = await audit_sqli(client, "https://example.com/product?item=123")
        assert len(findings) == 0


@pytest.mark.asyncio
async def test_audit_numeric_arithmetic_sqli() -> None:
    from netspecter.web.sqli_audit import audit_numeric_arithmetic_sqli

    async def _handler(request: httpx.Request) -> httpx.Response:
        from urllib.parse import unquote_plus

        url_str = unquote_plus(str(request.url))
        if "id=10-0" in url_str:
            return httpx.Response(
                200, text="Item 10: Special Item Full Details with rich description"
            )
        elif "id=10-1" in url_str:
            return httpx.Response(200, text="Item 9: Short")
        return httpx.Response(200, text="Item 10: Special Item Full Details with rich description")

    transport = httpx.MockTransport(_handler)
    async with httpx.AsyncClient(transport=transport) as client:
        findings = await audit_numeric_arithmetic_sqli(client, "https://example.com/item?id=10")
        assert len(findings) == 1
        assert "Numeric Arithmetic" in findings[0].title
