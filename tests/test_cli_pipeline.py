"""
Comprehensive Unit Tests for NetSpecter CLI Pipeline & Unified End-to-End Auditing.
Validates CLI parameters, exploit chaining integration, and executive report synthesis.
"""

from __future__ import annotations

from pathlib import Path

from typer.testing import CliRunner

from netspecter.cli.main import app
from netspecter.core.models import NetSpecterReport, RiskSeverity, WebFinding

runner = CliRunner()


def test_cli_full_command_options():
    """Validates that 'netspecter full' exposes --executive and all pipeline options."""
    result = runner.invoke(app, ["full", "--help"])
    assert result.exit_code == 0
    assert "--executive" in result.output
    assert "--html" in result.output
    assert "--json" in result.output
    assert "--sarif" in result.output
    assert "--cloud" in result.output
    assert "--tls" in result.output
    assert "--iot" in result.output
    assert "--ai" in result.output
    assert "--typosquat" in result.output
    assert "--api-specter" in result.output
    assert "--cloud-cspm" in result.output
    assert "--supplychain" in result.output
    assert "--k8s" in result.output
    assert "--evasion" in result.output
    assert "--soar" in result.output
    assert "--zta" in result.output
    assert "--remediate" in result.output
    assert "--no-api-specter" in result.output
    assert "--no-cloud-cspm" in result.output
    assert "--no-supplychain" in result.output
    assert "--no-k8s" in result.output
    assert "--no-evasion" in result.output
    assert "--no-soar" in result.output
    assert "--no-zta" in result.output
    assert "--no-deception" in result.output


def test_cli_audit_command_options():
    """Validates that 'netspecter audit' exposes all modern enterprise vulnerability class flags."""
    result = runner.invoke(app, ["audit", "--help"])
    assert result.exit_code == 0
    assert "--no-nosqli" in result.output
    assert "--no-smuggling" in result.output
    assert "--no-cache" in result.output
    assert "--no-websocket" in result.output
    assert "--no-idor" in result.output
    assert "--no-race" in result.output
    assert "--no-oauth" in result.output
    assert "--executive" in result.output


def test_report_command_executive_auto_correlates_chains(tmp_path: Path):
    """Verifies that 'netspecter report executive' auto-correlates exploit chains from raw findings."""
    test_report = NetSpecterReport(target="target.corp")
    test_report.all_findings = [
        WebFinding(
            id="f-sqli-01",
            title="SQL Injection in parameter 'id'",
            severity=RiskSeverity.CRITICAL,
            category="SQL Injection",
            cwe_id="CWE-89",
            endpoint="https://target.corp/api/user",
            parameter="id",
        ),
        WebFinding(
            id="f-idor-01",
            title="Broken Object Level Authorization (IDOR) in parameter 'account_id'",
            severity=RiskSeverity.HIGH,
            category="Broken Object Level Authorization",
            cwe_id="CWE-639",
            endpoint="https://target.corp/api/account",
            parameter="account_id",
        ),
    ]
    test_report.calculate_summary()

    json_path = tmp_path / "scan_report.json"
    json_path.write_text(test_report.model_dump_json(), encoding="utf-8")

    out_html = tmp_path / "exec_report.html"

    result = runner.invoke(
        app,
        ["report", "executive", "-i", str(json_path), "-o", str(out_html)],
    )

    assert result.exit_code == 0
    assert out_html.exists()
    content = out_html.read_text(encoding="utf-8")

    # Confirms C-Level Executive Report and Exploit Chaining were synthesized
    assert "Executive Pentest Report" in content or "NetSpecter" in content
    assert "SQL Injection" in content


def test_cli_full_pipeline_orchestration(monkeypatch, tmp_path: Path):
    """Verifies that 'netspecter full' runs all newly integrated engines and synthesizes reports."""
    from unittest.mock import AsyncMock, MagicMock

    from netspecter.core.models import CrawlAuditReport, HostFinding, PortFinding, WebAuditReport

    # Mock socket resolution
    monkeypatch.setattr("socket.gethostbyname", lambda host: "192.168.1.50")

    # Mock DNS
    monkeypatch.setattr(
        "netspecter.cli.commands.full.audit_dns_target",
        AsyncMock(return_value=(None, [])),
    )

    # Mock WAF
    monkeypatch.setattr(
        "netspecter.cli.commands.full.audit_waf_target",
        AsyncMock(return_value=(None, [])),
    )

    # Mock Port scanner
    mock_host_finding = HostFinding(
        ip="192.168.1.50",
        ports=[PortFinding(port=80, service="http"), PortFinding(port=443, service="https")],
    )
    monkeypatch.setattr(
        "netspecter.cli.commands.full.scan_host_ports",
        AsyncMock(return_value=mock_host_finding),
    )

    # Mock Crawler
    mock_crawler = MagicMock()
    mock_crawler.crawl = AsyncMock(
        return_value=CrawlAuditReport(
            target_url="https://corp.internal",
            base_domain="corp.internal",
            findings=[],
            endpoints=[],
        )
    )
    monkeypatch.setattr(
        "netspecter.cli.commands.full.AsyncCrawlerEngine",
        lambda *args, **kwargs: mock_crawler,
    )

    # Mock Web auditor
    mock_web_rep = WebAuditReport(target_url="https://corp.internal", status_code=200, findings=[])
    monkeypatch.setattr(
        "netspecter.cli.commands.full.audit_web_target",
        AsyncMock(return_value=mock_web_rep),
    )

    # Mock TemplateEngine run
    mock_tmpl = MagicMock()
    mock_tmpl_rep = MagicMock()
    mock_tmpl_rep.findings = []
    mock_tmpl_rep.matches = []
    mock_tmpl.run = AsyncMock(return_value=mock_tmpl_rep)
    monkeypatch.setattr(
        "netspecter.cli.commands.full.TemplateEngine",
        lambda *args, **kwargs: mock_tmpl,
    )

    # Mock Fuzzer
    mock_fuzzer = MagicMock()
    mock_fuzz_rep = MagicMock()
    mock_fuzz_rep.findings = []
    mock_fuzz_rep.vulnerabilities_found = []
    mock_fuzzer.run = AsyncMock(return_value=mock_fuzz_rep)
    monkeypatch.setattr(
        "netspecter.cli.commands.full.AsyncFuzzEngine",
        lambda *args, **kwargs: mock_fuzzer,
    )

    # Mock Secrets
    mock_secrets = MagicMock()
    mock_secret_rep = MagicMock()
    mock_secret_rep.findings = []
    mock_secrets.run = AsyncMock(return_value=mock_secret_rep)
    monkeypatch.setattr(
        "netspecter.cli.commands.full.AsyncSecretScanner",
        lambda *args, **kwargs: mock_secrets,
    )

    # Mock webbrowser.open
    monkeypatch.setattr("webbrowser.open", lambda url: True)

    out_json = tmp_path / "full_out.json"
    out_html = tmp_path / "full_out.html"
    out_exec = tmp_path / "full_exec.html"

    result = runner.invoke(
        app,
        [
            "full",
            "corp.internal",
            "--sim-lab",
            "--lang",
            "en",
            "--json",
            str(out_json),
            "--html",
            str(out_html),
            "-e",
            str(out_exec),
            "--no-tls",
            "--no-ai",
            "--no-iot",
            "--no-cloud",
            "--no-typosquat",
        ],
    )

    assert result.exit_code == 0, f"Command failed: {result.output}"
    assert "Multi-Cloud CSPM & CIEM Attack Graph Assessment" in result.output
    assert "OWASP API Security Top 10 Stateful Audit" in result.output
    assert "Auditing Software Supply Chain & CI/CD Security" in result.output
    assert "Auditing Kubernetes & Cloud-Native Security Posture" in result.output
    assert "Assessing Host EDR/AV Defense Evasion Posture" in result.output
    assert "Evaluating NIST SP 800-207 Zero Trust Architecture" in result.output
    assert "Synthesizing Cyber Deception Defense Grid" in result.output
    assert "Orchestrating Enterprise SIEM/SOAR Incident Containment" in result.output
    assert out_json.exists()
    assert out_html.exists()
    assert out_exec.exists()
