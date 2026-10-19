"""
Unit and integration tests for `netspecter bas` CLI commands.
Validates campaign execution, matrix queries, profile listings, and Sigma rule display.
"""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from netspecter.cli.main import app as cli_app

runner = CliRunner()


def test_cli_bas_profiles() -> None:
    """Test `netspecter bas profiles` output."""
    result = runner.invoke(cli_app, ["bas", "profiles"])
    assert result.exit_code == 0
    assert "Curated Adversary Profiles" in result.stdout
    assert "apt29" in result.stdout
    assert "fin7" in result.stdout
    assert "sandworm" in result.stdout

    # Test JSON mode
    json_result = runner.invoke(cli_app, ["bas", "profiles", "--json"])
    assert json_result.exit_code == 0
    data = json.loads(json_result.stdout)
    assert "profiles" in data
    assert len(data["profiles"]) >= 6


def test_cli_bas_matrix() -> None:
    """Test `netspecter bas matrix` output."""
    result = runner.invoke(cli_app, ["bas", "matrix"])
    assert result.exit_code == 0
    assert "MITRE ATT&CK Enterprise Matrix Navigator" in result.stdout
    assert "TA0043" in result.stdout
    assert "Initial Access" in result.stdout

    # Test tactic filter
    filtered_result = runner.invoke(cli_app, ["bas", "matrix", "--tactic", "Execution"])
    assert filtered_result.exit_code == 0
    assert "TA0002" in filtered_result.stdout
    assert "TA0043" not in filtered_result.stdout


def test_cli_bas_run(tmp_path: Path) -> None:
    """Test `netspecter bas run <target>` simulation execution and Sigma export."""
    sigma_out = tmp_path / "exported_sigma_pack.yml"

    result = runner.invoke(
        cli_app,
        [
            "bas",
            "run",
            "192.168.1.100",
            "--profile",
            "apt29",
            "--dry-run",
            "--export-sigma",
            str(sigma_out),
        ],
    )
    assert result.exit_code == 0
    assert "Breach & Attack Simulation (BAS) Execution" in result.stdout
    assert "APT29 (Cozy Bear / Nobelium)" in result.stdout
    assert "Defensive Posture & Detection Scorecard" in result.stdout
    assert "Regulatory Compliance Posture Alignment" in result.stdout

    # Verify exported Sigma file
    assert sigma_out.is_file()
    content = sigma_out.read_text(encoding="utf-8")
    assert "NetSpecter BAS Generated Sigma Defense Pack" in content


def test_cli_bas_run_json() -> None:
    """Test `netspecter bas run` JSON output format."""
    result = runner.invoke(
        cli_app,
        [
            "bas",
            "run",
            "target.internal",
            "--profile",
            "fin7",
            "--json",
        ],
    )
    assert result.exit_code == 0
    data = json.loads(result.stdout)
    assert "campaign_id" in data
    assert data["target"] == "target.internal"
    assert data["profile"]["actor_id"] == "fin7"
    assert "detection_posture_score" in data
    assert "results" in data


def test_cli_bas_sigma_rule() -> None:
    """Test `netspecter bas sigma <technique_id>` inspection."""
    result = runner.invoke(cli_app, ["bas", "sigma", "T1059.001"])
    assert result.exit_code == 0
    assert "Sigma Detection Rule Definition" in result.stdout
    assert "T1059.001" in result.stdout
    assert "powershell.exe" in result.stdout

    # Non-existent technique
    bad_result = runner.invoke(cli_app, ["bas", "sigma", "T9999.999"])
    assert bad_result.exit_code == 1
    assert "not found in catalog" in bad_result.stdout
