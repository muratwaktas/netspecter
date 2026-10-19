"""
Unit and integration tests for `netspecter simulate` CLI command.
"""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from netspecter.cli.main import app as cli_app
from netspecter.core.models import (
    HostFinding,
    NetSpecterReport,
    PortFinding,
    PortStatus,
    RiskSeverity,
    ServiceInfo,
    WebFinding,
)

runner = CliRunner()


def _create_sample_report_file(tmp_path: Path) -> Path:
    rep = NetSpecterReport(
        target="corp-sim.internal",
        scan_type="autonomous",
    )
    rep.hosts = [
        HostFinding(
            ip="192.168.10.5",
            is_up=True,
            ports=[
                PortFinding(
                    port=22,
                    status=PortStatus.OPEN,
                    service=ServiceInfo(name="ssh", product="OpenSSH", version="8.9p1"),
                )
            ],
        )
    ]
    rep.all_findings = [
        WebFinding(
            id="f-ssh-cve",
            title="OpenSSH RegreSSHion Remote Code Execution (CVE-2024-6387)",
            severity=RiskSeverity.CRITICAL,
            endpoint="192.168.10.5:22",
            cve_id="CVE-2024-6387",
            is_cisa_kev=True,
            epss_score=0.96,
            cvss_score=9.8,
        )
    ]
    rep.calculate_summary()

    report_file = tmp_path / "sample_report.json"
    report_file.write_text(rep.model_dump_json(indent=2), encoding="utf-8")
    return report_file


def test_cli_simulate_help():
    """Verify `netspecter simulate --help` output."""
    res = runner.invoke(cli_app, ["simulate", "--help"])
    assert res.exit_code == 0
    assert "Adversary multi-hop attack simulation" in res.output
    assert "--patch" in res.output
    assert "--export-playbook" in res.output
    assert "--export-scripts" in res.output


def test_cli_simulate_with_report_file(tmp_path: Path):
    """Verify executing simulation on an existing NetSpecter report JSON."""
    report_file = _create_sample_report_file(tmp_path)
    res = runner.invoke(cli_app, ["simulate", str(report_file)])
    assert res.exit_code == 0
    assert "corp-sim.internal" in res.output
    assert "Adversary Path Simulation & Threat Telemetry" in res.output
    assert "Turnkey Autonomous Remediation Artifacts" in res.output


def test_cli_simulate_json_mode(tmp_path: Path):
    """Verify executing simulation with --json outputs valid JSON with telemetry."""
    report_file = _create_sample_report_file(tmp_path)
    res = runner.invoke(cli_app, ["simulate", str(report_file), "--json"])
    assert res.exit_code == 0
    data = json.loads(res.output)
    assert data["target"] == "corp-sim.internal"
    assert "graph" in data
    assert "simulation" in data
    assert "remediation_summary" in data
    assert len(data["patches"]) >= 1


def test_cli_simulate_what_if_patch(tmp_path: Path):
    """Verify What-If mitigation simulation against a specific CVE."""
    report_file = _create_sample_report_file(tmp_path)
    res = runner.invoke(cli_app, ["simulate", str(report_file), "--patch", "CVE-2024-6387"])
    assert res.exit_code == 0
    assert "What-If Remediation Simulation Impact Assessment" in res.output
    assert "CVE-2024-6387" in res.output
    assert "Risk Reduction" in res.output


def test_cli_simulate_exports(tmp_path: Path):
    """Verify exporting Ansible playbook and bash scripts."""
    report_file = _create_sample_report_file(tmp_path)
    playbook_file = tmp_path / "out_playbook.yml"
    scripts_dir = tmp_path / "out_scripts"

    res = runner.invoke(
        cli_app,
        [
            "simulate",
            str(report_file),
            "--export-playbook",
            str(playbook_file),
            "--export-scripts",
            str(scripts_dir),
        ],
    )
    assert res.exit_code == 0
    assert playbook_file.is_file()
    assert "hosts: all" in playbook_file.read_text(encoding="utf-8")
    assert scripts_dir.is_dir()
    manifest_file = scripts_dir / "remediation_manifest.json"
    assert manifest_file.is_file()


def test_cli_simulate_mermaid(tmp_path: Path):
    """Verify --mermaid prints valid Mermaid flowchart format."""
    report_file = _create_sample_report_file(tmp_path)
    res = runner.invoke(cli_app, ["simulate", str(report_file), "--mermaid"])
    assert res.exit_code == 0
    assert "graph LR" in res.output or "Mermaid Attack Graph" in res.output
