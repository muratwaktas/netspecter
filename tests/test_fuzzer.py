"""
Unit and Integration Tests for NetSpecter Active Vulnerability Fuzzer.
Validates parameter extraction, SQLi, Reflected XSS, LFI, and Open Redirect
detection using non-destructive MockTransport responses.
"""

from __future__ import annotations

import httpx
import pytest
from typer.testing import CliRunner

from netspecter.cli.main import app
from netspecter.core.models import (
    CrawlAuditReport,
    DiscoveredEndpoint,
    DiscoveredForm,
    FormInput,
    RiskSeverity,
)
from netspecter.fuzzer.engine import AsyncFuzzEngine
from netspecter.fuzzer.models import InjectionTarget, InjectionType


def test_extract_injection_targets_from_url():
    """Verify parameter extraction from raw query strings."""
    engine = AsyncFuzzEngine(
        target_url="https://example.com/search?query=security&category=web&page=1"
    )
    targets = engine.extract_injection_targets()

    assert len(targets) == 3
    param_names = [t.param_name for t in targets]
    assert "query" in param_names
    assert "category" in param_names
    assert "page" in param_names

    for t in targets:
        assert t.method == "GET"
        assert t.url.startswith("https://example.com/search")


def test_extract_injection_targets_from_crawler():
    """Verify injection target extraction from crawled forms and endpoints."""
    mock_crawl = CrawlAuditReport(
        target_url="https://example.com",
        base_domain="example.com",
        endpoints=[
            DiscoveredEndpoint(
                url="https://example.com/items?id=10&sort=desc",
                depth=1,
                parameters=["id", "sort"],
            )
        ],
        forms=[
            DiscoveredForm(
                page_url="https://example.com/login_page",
                action_url="https://example.com/login",
                method="POST",
                inputs=[
                    FormInput(name="username", input_type="text", value="admin"),
                    FormInput(name="password", input_type="password", value="pass"),
                    FormInput(name="csrf_token", input_type="hidden", value="xyz123"),
                    FormInput(name="submit", input_type="submit", value="Log In"),
                ],
            )
        ],
    )

    engine = AsyncFuzzEngine(target_url="https://example.com", crawl_report=mock_crawl)
    targets = engine.extract_injection_targets()

    # Should have id, sort, username, password (csrf_token & submit excluded)
    param_names = [t.param_name for t in targets]
    assert "id" in param_names
    assert "sort" in param_names
    assert "username" in param_names
    assert "password" in param_names
    assert "csrf_token" not in param_names
    assert "submit" not in param_names

    post_targets = [t for t in targets if t.method == "POST"]
    assert len(post_targets) == 2


@pytest.mark.asyncio
async def test_fuzz_sqli_detection():
    """Verify active SQL injection detection via database syntax error patterns."""

    def handler(request: httpx.Request) -> httpx.Response:
        url_str = str(request.url)
        if "'" in url_str or "%27" in url_str:
            err_msg = "Warning: mysql_fetch_array(): You have an error in your SQL syntax near '''"
            return httpx.Response(
                500, text=f"<html><body><h1>Database Error</h1><p>{err_msg}</p></body></html>"
            )
        return httpx.Response(200, text="<html><body>User details: John Doe</body></html>")

    transport = httpx.MockTransport(handler)
    engine = AsyncFuzzEngine(
        target_url="https://vuln-shop.test/user?id=1",
        enabled_modules=[InjectionType.SQLI],
        transport=transport,
    )

    report = await engine.run()
    assert len(report.vulnerabilities_found) == 1
    proof = report.vulnerabilities_found[0]
    assert proof.vuln_type == InjectionType.SQLI
    assert proof.parameter == "id"
    assert proof.severity == RiskSeverity.CRITICAL
    assert "MySQL" in proof.evidence
    assert len(report.findings) == 1
    assert "SQL Injection (SQLi)" in report.findings[0].title


@pytest.mark.asyncio
async def test_fuzz_reflected_xss_detection():
    """Verify unencoded HTML reflection detection of canary tokens."""

    def handler(request: httpx.Request) -> httpx.Response:
        q_val = request.url.params.get("q", "")
        # VULNERABLE: Reflects query without HTML entity escaping
        html = f"<html><body><h1>Search results for: {q_val}</h1></body></html>"
        return httpx.Response(200, text=html, headers={"content-type": "text/html; charset=utf-8"})

    transport = httpx.MockTransport(handler)
    engine = AsyncFuzzEngine(
        target_url="https://vuln-search.test/search?q=phone",
        enabled_modules=[InjectionType.XSS],
        transport=transport,
    )

    report = await engine.run()
    assert len(report.vulnerabilities_found) == 1
    proof = report.vulnerabilities_found[0]
    assert proof.vuln_type == InjectionType.XSS
    assert proof.parameter == "q"
    assert proof.severity == RiskSeverity.HIGH
    assert "Unencoded HTML reflection" in proof.evidence
    assert len(report.findings) == 1
    assert "Reflected Cross-Site Scripting (XSS)" in report.findings[0].title


@pytest.mark.asyncio
async def test_fuzz_lfi_detection():
    """Verify path traversal / LFI detection on candidate file parameters."""

    def handler(request: httpx.Request) -> httpx.Response:
        file_val = request.url.params.get("file", "")
        if "etc/passwd" in file_val:
            passwd_content = (
                "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
            )
            return httpx.Response(200, text=passwd_content)
        return httpx.Response(200, text="<html><body>Welcome to Document Viewer</body></html>")

    transport = httpx.MockTransport(handler)
    engine = AsyncFuzzEngine(
        target_url="https://vuln-docs.test/view?file=about.html",
        enabled_modules=[InjectionType.LFI],
        transport=transport,
    )

    report = await engine.run()
    assert len(report.vulnerabilities_found) == 1
    proof = report.vulnerabilities_found[0]
    assert proof.vuln_type == InjectionType.LFI
    assert proof.parameter == "file"
    assert proof.severity == RiskSeverity.CRITICAL
    assert "root:.*:0:0:" in proof.evidence or "root:" in proof.evidence


@pytest.mark.asyncio
async def test_fuzz_open_redirect_detection():
    """Verify open redirect detection on target redirection parameters."""

    def handler(request: httpx.Request) -> httpx.Response:
        dest_val = request.url.params.get("redirect", "")
        if "example.com" in dest_val:
            return httpx.Response(302, headers={"location": dest_val})
        return httpx.Response(200, text="Dashboard")

    transport = httpx.MockTransport(handler)
    engine = AsyncFuzzEngine(
        target_url="https://vuln-auth.test/login?redirect=/home",
        enabled_modules=[InjectionType.OPEN_REDIRECT],
        transport=transport,
    )

    report = await engine.run()
    assert len(report.vulnerabilities_found) == 1
    proof = report.vulnerabilities_found[0]
    assert proof.vuln_type == InjectionType.OPEN_REDIRECT
    assert proof.parameter == "redirect"
    assert proof.severity == RiskSeverity.MEDIUM
    assert "Location header reflected external domain" in proof.evidence


@pytest.mark.asyncio
async def test_fuzz_post_form_injection():
    """Verify parameter mutation and SQLi verification on POST forms."""

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST":
            body = request.read().decode("utf-8")
            if "username=" in body and ("'" in body or "%27" in body):
                return httpx.Response(
                    500,
                    text='sqlite3.OperationalError: near "\'": syntax error',
                )
        return httpx.Response(200, text="Login Page")

    transport = httpx.MockTransport(handler)
    mock_target = InjectionTarget(
        url="https://vuln-portal.test/api/login",
        method="POST",
        param_name="username",
        original_value="admin",
        is_form=True,
        form_action="https://vuln-portal.test/api/login",
        form_inputs={"username": "admin", "password": "secretpassword"},
    )

    engine = AsyncFuzzEngine(
        target_url="https://vuln-portal.test/api/login",
        enabled_modules=[InjectionType.SQLI],
        transport=transport,
    )

    # Directly audit the constructed POST target
    async with httpx.AsyncClient(transport=transport) as client:
        proof = await engine._test_sqli(client, mock_target)
        assert proof is not None
        assert proof.vuln_type == InjectionType.SQLI
        assert proof.http_method == "POST"
        assert "SQLite" in proof.evidence


@pytest.mark.asyncio
async def test_fuzz_cmdi_detection():
    """Verify active OS command injection detection via arithmetic shell evaluation."""
    from urllib.parse import unquote_plus

    def handler(request: httpx.Request) -> httpx.Response:
        url_decoded = unquote_plus(str(request.url))
        if "1160" in url_decoded or "731+429" in url_decoded:
            return httpx.Response(200, text="Execution result:\n1160\nProcess finished.")
        return httpx.Response(200, text="Ping gateway: 0 packets lost.")

    transport = httpx.MockTransport(handler)
    engine = AsyncFuzzEngine(
        target_url="https://vuln-network.test/diagnostics?cmd=ping",
        enabled_modules=[InjectionType.CMDI],
        transport=transport,
    )

    report = await engine.run()
    assert len(report.vulnerabilities_found) == 1
    proof = report.vulnerabilities_found[0]
    assert proof.vuln_type == InjectionType.CMDI
    assert proof.parameter == "cmd"
    assert proof.severity == RiskSeverity.CRITICAL
    assert len(report.findings) == 1
    assert "OS Command Injection (CMDi)" in report.findings[0].title


@pytest.mark.asyncio
async def test_fuzz_sqli_ibm_db2_detection():
    """Verify active SQL injection detection with IBM DB2 syntax error signature."""
    from urllib.parse import unquote_plus

    def handler(request: httpx.Request) -> httpx.Response:
        url_decoded = unquote_plus(str(request.url))
        if "'" in url_decoded:
            return httpx.Response(
                500,
                text="[IBM][CLI Driver][DB2/LINUXX8664] SQLSTATE=42601 A character, token, or clause is invalid.",
            )
        return httpx.Response(200, text="Valid record found.")

    transport = httpx.MockTransport(handler)
    engine = AsyncFuzzEngine(
        target_url="https://vuln-bank.test/account?id=10",
        enabled_modules=[InjectionType.SQLI],
        transport=transport,
    )

    report = await engine.run()
    assert len(report.vulnerabilities_found) == 1
    proof = report.vulnerabilities_found[0]
    assert proof.vuln_type == InjectionType.SQLI
    assert "IBM DB2" in proof.evidence


def test_cli_fuzz_command_help():
    """Verify CLI fuzz command options and help flags."""
    runner = CliRunner()
    res = runner.invoke(app, ["fuzz", "--help"])
    assert res.exit_code == 0
    assert "--crawl" in res.output
    assert "--modules" in res.output
    assert "--concurrency" in res.output
    assert "--retries" in res.output
    assert "--sarif" in res.output
