"""
Comprehensive Test Suite for NetSpecter SOAR & Purple Team Suite ("SpecterSOAR").
Tests SIEM formatters (ECS, Splunk HEC, Sentinel CEF, Syslog), Playbook execution,
MITRE D3FEND countermeasure ontology, Purple Team metrics, CLI commands, and REST API routes.
"""

from __future__ import annotations

import asyncio

import pytest
from starlette.testclient import TestClient
from typer.testing import CliRunner

from netspecter.cli.main import app as cli_app
from netspecter.core.models import NetSpecterReport, RiskSeverity, WebFinding
from netspecter.dashboard.app import create_app
from netspecter.soar import (
    ContainmentActionType,
    D3fendCatalog,
    D3fendMatrixEngine,
    D3fendTactic,
    PlaybookCatalog,
    PlaybookEngine,
    PlaybookExecutionStatus,
    PlaybookTriggerType,
    PurpleTeamEvaluator,
    PurpleTeamVerdict,
    SiemFormat,
    SiemStreamer,
    SoarReport,
    SpecterSoarEngine,
)

runner = CliRunner()


@pytest.fixture
def sample_finding() -> WebFinding:
    return WebFinding(
        id="FINDING-SOAR-TEST-01",
        title="[CRITICAL] Active Ransomware Encryptor Detected",
        severity=RiskSeverity.CRITICAL,
        category="Ransomware & Extortion",
        url="https://victim.corp/api/upload",
        endpoint="/api/upload",
        description="Mass file encryption activity detected in /data directory.",
        impact="Total operational loss and offline destruction.",
        remediation="Isolate host network and terminate suspicious processes.",
        cve_id="CVE-2024-6387",
    )


# -----------------------------------------------------------------------------
# 1. Models & Catalog Sanity Tests
# -----------------------------------------------------------------------------


def test_soar_models_and_enums() -> None:
    assert SiemFormat.ECS == "ECS"
    assert ContainmentActionType.HOST_NETWORK_ISOLATION == "HOST_NETWORK_ISOLATION"
    assert PlaybookTriggerType.RANSOMWARE_INDICATOR == "RANSOMWARE_INDICATOR"
    assert PlaybookExecutionStatus.SIMULATED_SUCCESS == "SIMULATED_SUCCESS"
    assert D3fendTactic.HARDEN == "Harden"
    assert PurpleTeamVerdict.DETECTED_ALERTED == "DETECTED_ALERTED"

    playbooks = PlaybookCatalog.get_builtin_playbooks()
    assert len(playbooks) >= 7

    cms = D3fendCatalog.get_all_countermeasures()
    assert len(cms) >= 11


# -----------------------------------------------------------------------------
# 2. Universal SIEM Serializer Tests (ECS, Splunk, CEF, Syslog)
# -----------------------------------------------------------------------------


def test_siem_streamer_ecs_format(sample_finding: WebFinding) -> None:
    ecs = SiemStreamer.format_ecs(sample_finding)
    assert "@timestamp" in ecs
    assert ecs["ecs"]["version"] == "8.11.0"
    assert ecs["event"]["severity"] == 10  # CRITICAL
    assert ecs["vulnerability"]["id"] == "CVE-2024-6387"
    assert "Active Ransomware" in ecs["message"]
    assert ecs["threat"]["framework"] == "MITRE ATT&CK"


def test_siem_streamer_splunk_hec_format(sample_finding: WebFinding) -> None:
    hec = SiemStreamer.format_splunk_hec(sample_finding, index="soc_alerts")
    assert hec["index"] == "soc_alerts"
    assert hec["sourcetype"] == "netspecter:alert"
    assert hec["event"]["event_id"] == "FINDING-SOAR-TEST-01"
    assert hec["event"]["severity"] == "CRITICAL"
    assert hec["event"]["cve"] == "CVE-2024-6387"


def test_siem_streamer_sentinel_cef_format(sample_finding: WebFinding) -> None:
    cef = SiemStreamer.format_sentinel_cef(sample_finding)
    assert cef.startswith("CEF:0|NetSpecter|NetSpecter-SOAR|0.1.0|")
    assert "FINDING-SOAR-TEST-01" in cef
    assert "cs2Label=CVE cs2=CVE-2024-6387" in cef
    assert "request=https://victim.corp/api/upload" in cef


def test_siem_streamer_syslog_rfc5424(sample_finding: WebFinding) -> None:
    syslog = SiemStreamer.format_syslog_rfc5424(sample_finding)
    assert syslog.startswith("<131>1")  # Critical/High priority
    assert "[netspecter@4321" in syslog
    assert 'id="FINDING-SOAR-TEST-01"' in syslog
    assert 'severity="CRITICAL"' in syslog


def test_siem_streamer_batch_stream(sample_finding: WebFinding) -> None:
    logs = asyncio.run(
        SiemStreamer.batch_stream_findings(
            findings=[sample_finding],
            format_type=SiemFormat.ECS,
            dry_run=True,
        )
    )
    assert len(logs) == 1
    assert logs[0].status == "SIMULATED"
    assert logs[0].format == SiemFormat.ECS


# -----------------------------------------------------------------------------
# 3. Playbook Matching, Execution & Script Generation Tests
# -----------------------------------------------------------------------------


def test_playbook_engine_matching() -> None:
    # Ransomware match
    pb_ransom = PlaybookEngine.match_playbook_for_finding(
        {"title": "LockBit Ransomware payload", "category": "Ransomware"}
    )
    assert pb_ransom is not None
    assert pb_ransom.playbook_id == "PLAYBOOK-HOST-ISO-01"

    # AWS IAM escalation match
    pb_aws = PlaybookEngine.match_playbook_for_finding(
        {"title": "Compromised AWS IAM AccessKey", "category": "Cloud"}
    )
    assert pb_aws is not None
    assert pb_aws.playbook_id == "PLAYBOOK-AWS-QUAR-02"

    # Active Directory match
    pb_ad = PlaybookEngine.match_playbook_for_finding(
        {"title": "Kerberoasting attack on Domain Controller", "category": "Active Directory"}
    )
    assert pb_ad is not None
    assert pb_ad.playbook_id == "PLAYBOOK-AD-CONTAIN-05"

    # Kubernetes match
    pb_k8s = PlaybookEngine.match_playbook_for_finding(
        {"title": "Container escape in Kubernetes pod", "category": "K8s"}
    )
    assert pb_k8s is not None
    assert pb_k8s.playbook_id == "PLAYBOOK-K8S-POD-06"


def test_playbook_execution_and_rollback() -> None:
    pb = PlaybookEngine.get_playbook("PLAYBOOK-HOST-ISO-01")
    assert pb is not None

    custom_params = {"host_ip": "10.200.1.5", "soc_management_ip": "10.0.0.99"}
    res = PlaybookEngine.execute_playbook(pb, target_params=custom_params, dry_run=True)

    assert res.status == PlaybookExecutionStatus.SIMULATED_SUCCESS
    assert res.playbook_id == "PLAYBOOK-HOST-ISO-01"
    assert len(res.executed_commands) == len(pb.steps)
    assert len(res.rollback_commands) > 0
    assert "10.0.0.99" in res.executed_commands[1]
    assert len(res.step_logs) == 3


def test_playbook_script_generation() -> None:
    # Linux bash script
    bash_script = PlaybookEngine.generate_containment_script("PLAYBOOK-AWS-QUAR-02")
    assert "#!/usr/bin/env bash" in bash_script
    assert "set -euo pipefail" in bash_script
    assert "aws iam put-user-policy" in bash_script
    assert "Rollback" in bash_script

    # Windows PowerShell script
    ps_script = PlaybookEngine.generate_containment_script("PLAYBOOK-AD-CONTAIN-05")
    assert "$ErrorActionPreference = 'Stop'" in ps_script
    assert "Disable-ADAccount" in ps_script


# -----------------------------------------------------------------------------
# 4. MITRE D3FEND Countermeasure Matrix Tests
# -----------------------------------------------------------------------------


def test_d3fend_matrix_evaluation() -> None:
    techniques = ["T1059.001", "T1003.001", "T1190", "T1486", "T9999_UNKNOWN"]
    matrix = D3fendMatrixEngine.evaluate_matrix(techniques)

    assert matrix.total_attack_techniques_analyzed == 5
    assert "T1059.001" in matrix.covered_techniques
    assert "T1003.001" in matrix.covered_techniques
    assert "T1190" in matrix.covered_techniques
    assert "T1486" in matrix.covered_techniques
    assert "T9999_UNKNOWN" in matrix.uncovered_techniques
    assert matrix.coverage_score == 80.0  # 4 / 5
    assert len(matrix.high_priority_gaps) == 1
    assert matrix.high_priority_gaps[0]["technique_id"] == "T9999_UNKNOWN"


# -----------------------------------------------------------------------------
# 5. Purple Team Evaluator Tests (MTTD/MTTR & Blindspots)
# -----------------------------------------------------------------------------


def test_purple_team_evaluator() -> None:
    report = PurpleTeamEvaluator.evaluate_purple_team_posture(target="finance.corp")

    assert report.total_tests_conducted >= 8
    assert report.overall_detection_coverage_percent > 0.0
    assert report.average_mttd_seconds > 0.0
    assert report.average_mttr_seconds > 0.0
    assert report.blindspot_count >= 1

    # Check that DNS C2 or container breakout is correctly flagged as blindspot
    blindspot_names = " ".join(report.critical_blindspots)
    assert "T1071.004" in blindspot_names or "T1611" in blindspot_names


# -----------------------------------------------------------------------------
# 6. Master SpecterSoarEngine & NetSpecterReport Ingestion Tests
# -----------------------------------------------------------------------------


def test_master_soar_engine_full_flow(sample_finding: WebFinding) -> None:
    report: SoarReport = asyncio.run(
        SpecterSoarEngine.run_assessment(
            findings=[sample_finding],
            target="victim.corp",
            siem_format=SiemFormat.ECS,
            dry_run=True,
            auto_contain=False,
        )
    )

    assert report.target == "victim.corp"
    assert report.siem_events_generated == 1
    assert len(report.executed_playbooks) >= 1
    assert report.d3fend_matrix is not None
    assert report.purple_team_report is not None

    # Test to_web_findings
    elevated_findings = report.to_web_findings()
    assert len(elevated_findings) > 0
    assert any("DEFENSE BLINDSPOT" in f.title for f in elevated_findings)

    # Ingest into NetSpecterReport
    ns_report = NetSpecterReport(target="victim.corp")
    ns_report.soar_report = report
    ns_report.calculate_summary()

    # Verify that elevated findings are present in all_findings
    matching = [f for f in ns_report.all_findings if "DEFENSE BLINDSPOT" in f.title]
    assert len(matching) > 0


def test_soar_demo_report_generation() -> None:
    demo = SpecterSoarEngine.generate_demo_report("demo.corp")
    assert demo.target == "demo.corp"
    assert demo.siem_events_generated >= 4
    assert len(demo.executed_playbooks) >= 2


# -----------------------------------------------------------------------------
# 7. CLI Subcommand Tests (`netspecter soar ...`)
# -----------------------------------------------------------------------------


def test_cli_soar_playbooks() -> None:
    res = runner.invoke(cli_app, ["soar", "playbooks"])
    assert res.exit_code == 0
    assert "Emergency Host Network" in res.output
    assert "Loaded 7 automated containment playbooks" in res.output


def test_cli_soar_run_playbook() -> None:
    res = runner.invoke(
        cli_app, ["soar", "playbook", "PLAYBOOK-HOST-ISO-01", "--target-host", "10.0.0.1"]
    )
    assert res.exit_code == 0
    assert "Playbook Execution Workflow" in res.output
    assert "SIMULATED_SUCCESS" in res.output


def test_cli_soar_script() -> None:
    res = runner.invoke(cli_app, ["soar", "script", "PLAYBOOK-AWS-QUAR-02"])
    assert res.exit_code == 0
    assert "#!/usr/bin/env bash" in res.output
    assert "aws iam put-user-policy" in res.output


def test_cli_soar_d3fend() -> None:
    res = runner.invoke(cli_app, ["soar", "d3fend", "--technique", "T1059.001"])
    assert res.exit_code == 0
    assert "MITRE D3FEND Defensive Posture" in res.output


def test_cli_soar_purple() -> None:
    res = runner.invoke(cli_app, ["soar", "purple", "--target", "test.corp"])
    assert res.exit_code == 0
    assert "Purple Team Posture Telemetry" in res.output
    assert "Mean Time to Detect (MTTD)" in res.output


def test_cli_soar_stream_siem() -> None:
    res = runner.invoke(cli_app, ["soar", "stream-siem", "--format", "ECS"])
    assert res.exit_code == 0
    assert "Serialized Event Payload (ECS):" in res.output
    assert "SIEM Event Stream Status: SIMULATED" in res.output


def test_cli_soar_eval() -> None:
    res = runner.invoke(cli_app, ["soar", "eval", "--target", "eval.corp"])
    assert res.exit_code == 0
    assert "SpecterSOAR Master Assessment Summary" in res.output


# -----------------------------------------------------------------------------
# 8. Dashboard REST API Endpoint Tests (`/api/soar/...`)
# -----------------------------------------------------------------------------


def test_dashboard_soar_api_endpoints() -> None:
    app = create_app()
    client = TestClient(app)

    # 1. GET /api/soar/playbooks
    r_list = client.get("/api/soar/playbooks")
    assert r_list.status_code == 200
    data = r_list.json()
    assert data["total"] >= 7

    # 2. GET /api/soar/playbooks/{id}
    r_get = client.get("/api/soar/playbooks/PLAYBOOK-HOST-ISO-01")
    assert r_get.status_code == 200
    assert r_get.json()["name"] == "Emergency Host Network Isolation"

    # 3. POST /api/soar/playbooks/{id}/execute
    r_exec = client.post(
        "/api/soar/playbooks/PLAYBOOK-HOST-ISO-01/execute",
        json={"target_params": {"host_ip": "172.16.0.4"}, "dry_run": True},
    )
    assert r_exec.status_code == 200
    assert r_exec.json()["status"] == "SIMULATED_SUCCESS"

    # 4. POST /api/soar/playbooks/{id}/script
    r_script = client.post(
        "/api/soar/playbooks/PLAYBOOK-HOST-ISO-01/script",
        json={"target_params": {"host_ip": "172.16.0.4"}},
    )
    assert r_script.status_code == 200
    assert "#!/usr/bin/env bash" in r_script.json()["script"]

    # 5. GET /api/soar/d3fend
    r_d3fend = client.get("/api/soar/d3fend?technique=T1059.001&technique=T1190")
    assert r_d3fend.status_code == 200
    assert r_d3fend.json()["coverage_score"] == 100.0

    # 6. POST /api/soar/purple/evaluate
    r_purple = client.post(
        "/api/soar/purple/evaluate",
        json={"target": "api-test.corp", "techniques": ["T1059.001", "T1071.004"]},
    )
    assert r_purple.status_code == 200
    assert r_purple.json()["total_tests_conducted"] == 2

    # 7. POST /api/soar/siem/stream
    r_siem = client.post(
        "/api/soar/siem/stream",
        json={"format": "ECS", "dry_run": True},
    )
    assert r_siem.status_code == 200
    assert r_siem.json()["total_streamed"] >= 1

    # 8. GET /api/soar/demo
    r_demo = client.get("/api/soar/demo")
    assert r_demo.status_code == 200
    assert r_demo.json()["target"] == "enterprise.corp"
