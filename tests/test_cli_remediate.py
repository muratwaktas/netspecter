"""
Unit and integration tests for `netspecter remediate` and `netspecter patch` CLI commands.
"""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from netspecter.cli.main import app as cli_app
from netspecter.core.i18n import is_turkish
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
        target="remediate-test.corp",
        scan_type="comprehensive",
    )
    rep.hosts = [
        HostFinding(
            ip="10.0.1.15",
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
            id="find-cve-regresshion",
            title="OpenSSH RegreSSHion Remote Code Execution (CVE-2024-6387)",
            severity=RiskSeverity.CRITICAL,
            endpoint="10.0.1.15:22",
            cve_id="CVE-2024-6387",
            is_cisa_kev=True,
        ),
        WebFinding(
            id="find-h2-rapid-reset",
            title="HTTP/2 Rapid Reset Stream Abuse (CVE-2023-44487)",
            severity=RiskSeverity.HIGH,
            endpoint="https://remediate-test.corp",
            cve_id="CVE-2023-44487",
        ),
    ]
    rep.calculate_summary()

    report_file = tmp_path / "sample_audit_report.json"
    report_file.write_text(rep.model_dump_json(indent=2), encoding="utf-8")
    return report_file


def test_cli_remediate_help():
    """Verify `netspecter remediate --help` output."""
    res = runner.invoke(cli_app, ["remediate", "--help"])
    assert res.exit_code == 0
    assert "Autonomous Remediation & Patch Synthesizer" in res.output
    assert "--from-report" in res.output
    assert "--cve" in res.output
    assert "--out" in res.output
    assert "--playbook" in res.output


def test_cli_patch_alias_help():
    """Verify `netspecter patch --help` alias works identically."""
    res = runner.invoke(cli_app, ["patch", "--help"])
    assert res.exit_code == 0
    assert "Autonomous Remediation & Patch Synthesizer" in res.output


def test_cli_remediate_with_cves_and_export(tmp_path: Path):
    """Verify synthesizing patches directly from target and CVE flags."""
    out_dir = tmp_path / "patches_cve"
    res = runner.invoke(
        cli_app,
        [
            "remediate",
            "192.168.1.100",
            "--cve",
            "CVE-2024-6387",
            "--cve",
            "CVE-2023-48795",
            "--out",
            str(out_dir),
        ],
    )
    assert res.exit_code == 0
    expected_title = (
        "Otonom Zafiyet Giderme ve Yama Sentezleyici"
        if is_turkish()
        else "Autonomous Remediation & Patch Synthesizer"
    )
    assert expected_title in res.output
    assert "192.168.1.100" in res.output

    assert out_dir.is_dir()
    assert (out_dir / "site_remediation.yml").exists()
    assert (out_dir / "remediate_cve_2024_6387_regresshion.sh").exists()
    assert (out_dir / "remediate_cve_2023_48795_terrapin.sh").exists()
    assert (out_dir / "remediation_manifest.json").exists()


def test_cli_remediate_from_report_file(tmp_path: Path):
    """Verify synthesizing patches from an existing NetSpecter report JSON."""
    report_file = _create_sample_report_file(tmp_path)
    out_dir = tmp_path / "patches_report"

    res = runner.invoke(
        cli_app,
        [
            "remediate",
            str(report_file),
            "--out",
            str(out_dir),
        ],
    )
    assert res.exit_code == 0
    assert "remediate-test.corp" in res.output
    assert (out_dir / "site_remediation.yml").exists()
    assert (out_dir / "remediate_cve_2024_6387_regresshion.sh").exists()
    assert (out_dir / "h2_rapid_reset_mitigation.conf").exists()


def test_cli_remediate_json_mode():
    """Verify --json returns machine-readable RemediationBundle JSON."""
    res = runner.invoke(
        cli_app,
        [
            "remediate",
            "api.internal",
            "--cve",
            "CVE-2024-6387",
            "--json",
        ],
    )
    assert res.exit_code == 0
    data = json.loads(res.output)
    assert data["target"] == "api.internal"
    assert data["total_patches"] >= 1
    assert any(p["cve_id"] == "CVE-2024-6387" for p in data["patches"])
    assert "ansible_playbook" in data


def test_cli_remediate_no_playbook(tmp_path: Path):
    """Verify --no-playbook excludes site_remediation.yml."""
    out_dir = tmp_path / "patches_no_pb"
    res = runner.invoke(
        cli_app,
        [
            "remediate",
            "10.0.0.5",
            "--cve",
            "CVE-2024-6387",
            "--no-playbook",
            "--out",
            str(out_dir),
        ],
    )
    assert res.exit_code == 0
    assert not (out_dir / "site_remediation.yml").exists()
    assert (out_dir / "remediate_cve_2024_6387_regresshion.sh").exists()
