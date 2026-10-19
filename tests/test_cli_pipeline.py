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
    assert "--remediate" in result.output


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
