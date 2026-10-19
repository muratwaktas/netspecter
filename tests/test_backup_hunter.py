"""
Tests for NetSpecter Backup Artifacts & Sensitive Archive Hunter.
"""

from __future__ import annotations

import httpx
import pytest

from netspecter.core.models import RiskSeverity
from netspecter.web.backup_hunter import (
    audit_backup_artifacts,
    generate_candidate_paths,
    verify_backup_response,
)


def test_generate_candidate_paths_contextual() -> None:
    candidates = generate_candidate_paths("https://18mayis.com.tr")
    paths = [c["path"] for c in candidates]

    assert "backup.zip" in paths
    assert "backup.sql" in paths
    assert "18mayis.zip" in paths
    assert "18mayis.sql" in paths
    assert "18mayis_backup.zip" in paths


def test_verify_backup_response_zip() -> None:
    # Authentic ZIP response starting with PK\x03\x04
    resp_valid = httpx.Response(
        200,
        content=b"PK\x03\x04" + b"\x00" * 20,
        headers={"Content-Type": "application/zip"},
    )
    assert verify_backup_response(resp_valid, "zip") is True

    # Custom 404 HTML error page returned with 200 OK
    resp_false_positive = httpx.Response(
        200,
        text="<!DOCTYPE html><html><body>404 Not Found Page</body></html>",
        headers={"Content-Type": "text/html"},
    )
    assert verify_backup_response(resp_false_positive, "zip") is False


def test_verify_backup_response_sql() -> None:
    resp_sql = httpx.Response(
        200,
        text="-- MySQL dump 10.13\nCREATE TABLE `users` (\n  `id` int(11)\n);\nINSERT INTO `users` VALUES (1);",
        headers={"Content-Type": "text/plain"},
    )
    assert verify_backup_response(resp_sql, "sql") is True

    resp_html = httpx.Response(
        200,
        text="<html><body><h1>Custom Error</h1></body></html>",
        headers={"Content-Type": "text/html"},
    )
    assert verify_backup_response(resp_html, "sql") is False


def test_verify_backup_response_key() -> None:
    resp_key = httpx.Response(
        200,
        text="-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA0...",
        headers={"Content-Type": "text/plain"},
    )
    assert verify_backup_response(resp_key, "key") is True


@pytest.mark.asyncio
async def test_audit_backup_artifacts_detects_exposed_dump() -> None:
    async def handler(request: httpx.Request) -> httpx.Response:
        url_str = str(request.url)
        if url_str.endswith("backup.sql"):
            return httpx.Response(
                200,
                text="-- MySQL dump 10.13\nCREATE TABLE `accounts` (`id` int);\nINSERT INTO `accounts` VALUES (1);",
                headers={"Content-Type": "text/plain"},
            )
        return httpx.Response(404, text="Not Found")

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        findings = await audit_backup_artifacts(client, "https://example.com")
        assert len(findings) == 1
        assert findings[0].severity == RiskSeverity.CRITICAL
        assert "backup.sql" in findings[0].title
        assert "CWE-538" in (findings[0].cwe_id or "")
