"""
Unit and Integration Test Suite for NetSpecter Cyber Deception Grid ("DeceptionSpecter").
Covers canary token synthesis, endpoint breadcrumb seeding, honeypot listeners,
zero-false-positive intrusion alerts, SOAR containment, CLI commands, and Dashboard REST APIs.
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from netspecter.cli.main import app as cli_app
from netspecter.core.models import NetSpecterReport, RiskSeverity
from netspecter.dashboard.app import create_app
from netspecter.deception import (
    BreadcrumbEngine,
    BreadcrumbType,
    CanaryTokenGenerator,
    CanaryType,
    DeceptionSpecterEngine,
    HoneypotListener,
)

runner = CliRunner()


# =============================================================================
# 1. Canary Token Generator Unit Tests
# =============================================================================


def test_canary_token_generator_aws_key() -> None:
    token = CanaryTokenGenerator.create_aws_key(
        name="test-aws-trap", callback_host="traps.test.corp"
    )
    assert token.canary_type == CanaryType.AWS_KEY
    assert token.decoy_value.startswith("AKIA")
    assert len(token.decoy_value) == 20
    assert token.secret_value is not None
    assert len(token.secret_value) == 40
    assert "traps.test.corp" in token.callback_url
    assert not token.is_triggered
    assert token.trigger_count == 0


def test_canary_token_generator_web_endpoint() -> None:
    token = CanaryTokenGenerator.create_web_endpoint(
        endpoint_path="/hidden/backup.tar", callback_host="traps.test.corp"
    )
    assert token.canary_type == CanaryType.WEB_ENDPOINT
    assert "/hidden/backup.tar" in token.callback_url
    assert "canary_id=" in token.callback_url


def test_canary_token_generator_dns_token() -> None:
    token = CanaryTokenGenerator.create_dns_token(
        subdomain_prefix="secret-vault", callback_domain="traps.test.corp"
    )
    assert token.canary_type == CanaryType.DNS_TOKEN
    assert "secret-vault" in token.decoy_value
    assert token.callback_url.startswith("dns://")
    assert "traps.test.corp" in token.callback_url


def test_canary_token_generator_database_record() -> None:
    token, sql = CanaryTokenGenerator.create_database_record(
        table_name="members", callback_host="traps.test.corp"
    )
    assert token.canary_type == CanaryType.DATABASE_ROW
    assert "INSERT INTO members" in sql
    assert token.decoy_value in sql  # Fake email is in SQL statement
    assert "@traps.test.corp" in token.decoy_value


def test_canary_token_generator_ad_honey_user() -> None:
    token, ps = CanaryTokenGenerator.create_ad_honey_user(
        username="svc_sql_decoy", domain="test.local"
    )
    assert token.canary_type == CanaryType.AD_USER
    assert "New-ADUser" in ps
    assert "svc_sql_decoy" in ps
    assert "MSSQLSvc/" in ps  # SPN configured for Kerberoasting tripwire


def test_canary_token_generator_file_canary() -> None:
    token, content = CanaryTokenGenerator.create_file_canary(filename="api_keys.env")
    assert token.canary_type == CanaryType.FILE_DOCUMENT
    assert "api_keys.env" in token.name
    assert "VAULT_TOKEN=" in content
    assert token.callback_url in content


def test_canary_token_generator_ssh_key_trap() -> None:
    token, key_data = CanaryTokenGenerator.create_ssh_key_trap(
        key_name="id_rsa_decoy", honeypot_host="jumpbox.test.corp", honeypot_port=2222
    )
    assert token.canary_type == CanaryType.SSH_KEY
    assert "-----BEGIN OPENSSH PRIVATE KEY-----" in key_data
    assert "-----END OPENSSH PRIVATE KEY-----" in key_data
    assert "ssh://jumpbox.test.corp:2222" in token.callback_url


# =============================================================================
# 2. Breadcrumb Engine Tests
# =============================================================================


def test_breadcrumb_engine_generation_and_seeding() -> None:
    tokens = [
        CanaryTokenGenerator.create_aws_key(),
        CanaryTokenGenerator.create_web_endpoint(),
        CanaryTokenGenerator.create_file_canary()[0],
        CanaryTokenGenerator.create_ssh_key_trap()[0],
    ]

    breadcrumbs = BreadcrumbEngine.generate_breadcrumbs_for_tokens(
        tokens=tokens, honeypot_host="hp.internal.corp"
    )
    assert len(breadcrumbs) == 4

    types = {b.breadcrumb_type for b in breadcrumbs}
    assert BreadcrumbType.AWS_CREDENTIALS_FILE in types
    assert BreadcrumbType.BASH_HISTORY_ENTRY in types
    assert BreadcrumbType.ENV_FILE_SECRET in types
    assert BreadcrumbType.SSH_CONFIG_ENTRY in types

    # Linux Bash Script
    bash_script = BreadcrumbEngine.compile_seeding_script(breadcrumbs, os_platform="linux")
    assert "#!/usr/bin/env bash" in bash_script
    assert "mkdir -p" in bash_script
    assert "$HOME/.aws/credentials" in bash_script

    # Windows PowerShell Script
    win_script = BreadcrumbEngine.compile_seeding_script(breadcrumbs, os_platform="windows")
    assert "$ErrorActionPreference = 'SilentlyContinue'" in win_script
    assert "$env:USERPROFILE" in win_script
    assert "Out-File" in win_script


# =============================================================================
# 3. Honeypot Listener & Canary Trigger Tests
# =============================================================================


def test_honeypot_listener_catalog_and_trigger() -> None:
    honeypots = HoneypotListener.get_builtin_honeypot_services()
    assert len(honeypots) >= 4
    ports = {h.port for h in honeypots}
    assert 2222 in ports
    assert 6380 in ports
    assert 8088 in ports
    assert 10250 in ports

    token = CanaryTokenGenerator.create_aws_key(name="test-token")
    trigger_event = HoneypotListener.process_canary_trigger(
        token=token,
        source_ip="198.51.100.99",
        user_agent="boto3/1.34",
        request_data="STS GetCallerIdentity",
        auto_contain=True,
    )

    assert token.is_triggered
    assert token.trigger_count == 1
    assert trigger_event.token_name == "test-token"
    assert trigger_event.source_ip == "198.51.100.99"
    assert trigger_event.severity == RiskSeverity.CRITICAL
    assert trigger_event.containment_dispatched is True
    assert trigger_event.containment_playbook_id is not None


# =============================================================================
# 4. Master Deception Engine Tests
# =============================================================================


def test_deception_specter_engine_grid_and_simulation() -> None:
    grid = DeceptionSpecterEngine.build_deception_grid(
        target="corp.internal",
        callback_host="traps.corp.internal",
        honeypot_host="honeypots.corp.internal",
        script_platform="linux",
    )

    assert grid.target == "corp.internal"
    assert grid.total_canary_tokens == 7
    assert grid.total_breadcrumbs >= 4
    assert grid.total_honeypots >= 4
    assert grid.total_triggers == 0
    assert "#!/usr/bin/env bash" in grid.deployment_script

    # Simulate triggering the AWS key
    trig = DeceptionSpecterEngine.simulate_canary_trigger(
        report=grid,
        token_id_or_name="prod-backup",
        source_ip="203.0.113.88",
    )
    assert grid.total_triggers == 1
    assert trig.source_ip == "203.0.113.88"

    # Simulate triggering with unknown token name (should fallback gracefully)
    trig2 = DeceptionSpecterEngine.simulate_canary_trigger(
        report=grid,
        token_id_or_name="nonexistent-token",
        source_ip="192.0.2.1",
    )
    assert grid.total_triggers == 2
    assert trig2.source_ip == "192.0.2.1"


def test_deception_specter_engine_demo_report() -> None:
    demo = DeceptionSpecterEngine.generate_demo_report(target="demo.corp")
    assert demo.target == "demo.corp"
    assert demo.total_canary_tokens == 7
    assert demo.total_triggers == 2
    assert "ZERO-FALSE-POSITIVE" in demo.executive_summary

    # Verify to_web_findings
    findings = demo.to_web_findings()
    assert len(findings) == 2
    for f in findings:
        assert f.severity == RiskSeverity.CRITICAL
        assert "ACTIVE INTRUSION" in f.title
        assert "0.0% false positive" in (f.impact or "")


# =============================================================================
# 5. NetSpecterReport Ingestion Test
# =============================================================================


def test_netspecter_report_ingests_deception() -> None:
    demo = DeceptionSpecterEngine.generate_demo_report(target="target.enterprise")
    report = NetSpecterReport(
        target="target.enterprise",
        deception_report=demo,
    )
    report.calculate_summary()

    deception_findings = [f for f in report.all_findings if "DECEPTION-CANARY" in f.id]
    assert len(deception_findings) == 2
    assert report.summary.critical_findings >= 2


# =============================================================================
# 6. CLI Command Tests
# =============================================================================


def test_cli_deception_grid() -> None:
    res = runner.invoke(cli_app, ["deception", "grid", "--target", "bank.corp"])
    assert res.exit_code == 0
    assert "NetSpecter Cyber Deception Defense Grid" in res.output
    assert "Synthesized Canary Tokens" in res.output


def test_cli_deception_tokens() -> None:
    res = runner.invoke(cli_app, ["canary", "tokens"])
    assert res.exit_code == 0
    assert "Active Canary Tokens" in res.output
    assert "AWS_KEY" in res.output


def test_cli_deception_create_token() -> None:
    for t_type in ["aws", "web", "dns", "db", "ad", "file", "ssh"]:
        res = runner.invoke(
            cli_app, ["deception", "create-token", "--type", t_type, "--name", f"test-{t_type}"]
        )
        assert res.exit_code == 0
        assert "Generated Canary Token" in res.output


def test_cli_deception_breadcrumbs() -> None:
    res = runner.invoke(cli_app, ["deception", "breadcrumbs"])
    assert res.exit_code == 0
    assert "Forensic Endpoint Breadcrumbs" in res.output


def test_cli_deception_seed_script() -> None:
    res = runner.invoke(cli_app, ["deception", "seed-script", "--platform", "linux"])
    assert res.exit_code == 0
    assert "Turnkey Endpoint Seeding Script" in res.output
    assert "#!/usr/bin/env bash" in res.output

    res_win = runner.invoke(cli_app, ["deception", "seed-script", "--platform", "windows"])
    assert res_win.exit_code == 0
    assert "$ErrorActionPreference" in res_win.output


def test_cli_deception_honeypots() -> None:
    res = runner.invoke(cli_app, ["honeypot", "honeypots"])
    assert res.exit_code == 0
    assert "Decoy Honeypot Service Listeners" in res.output
    assert "2222" in res.output


def test_cli_deception_simulate_trigger() -> None:
    res = runner.invoke(
        cli_app,
        ["deception", "simulate-trigger", "--token", "prod-backup", "--ip", "198.51.100.77"],
    )
    assert res.exit_code == 0
    assert "CANARY TRIPWIRE TRIPPED" in res.output
    assert "198.51.100.77" in res.output


def test_cli_deception_demo() -> None:
    res = runner.invoke(cli_app, ["deception", "demo", "--target", "demo.internal"])
    assert res.exit_code == 0
    assert "DeceptionSpecter Grid Demonstration" in res.output
    assert "Captured Intrusion Events" in res.output


# =============================================================================
# 7. Dashboard REST API Tests
# =============================================================================


@pytest.fixture
def api_client() -> TestClient:
    app = create_app()
    return TestClient(app)


def test_api_deception_overview(api_client: TestClient) -> None:
    res = api_client.get("/api/deception/overview")
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "operational"
    assert "AWS_KEY" in data["supported_token_types"]
    assert len(data["default_honeypots"]) >= 4


def test_api_deception_grid(api_client: TestClient) -> None:
    res = api_client.post("/api/deception/grid", json={"target": "api-test.corp"})
    assert res.status_code == 200
    data = res.json()
    assert data["target"] == "api-test.corp"
    assert data["total_canary_tokens"] == 7
    assert len(data["tokens"]) == 7


def test_api_deception_honeypots(api_client: TestClient) -> None:
    res = api_client.get("/api/deception/honeypots")
    assert res.status_code == 200
    data = res.json()
    assert data["total_honeypots"] >= 4


def test_api_deception_create_token(api_client: TestClient) -> None:
    for t_type in ["aws", "web", "dns", "db", "ad", "file", "ssh"]:
        res = api_client.post(
            "/api/deception/create-token", json={"token_type": t_type, "name": f"token-{t_type}"}
        )
        assert res.status_code == 200
        data = res.json()
        assert "token" in data
        assert data["token"]["token_id"].startswith("canary-")


def test_api_deception_simulate_trigger(api_client: TestClient) -> None:
    res = api_client.post(
        "/api/deception/simulate-trigger",
        json={
            "target": "corp.test",
            "token_id_or_name": "prod-backup",
            "source_ip": "198.51.100.55",
        },
    )
    assert res.status_code == 200
    data = res.json()
    assert data["containment_dispatched"] is True
    assert data["event"]["source_ip"] == "198.51.100.55"


def test_api_deception_demo(api_client: TestClient) -> None:
    res = api_client.post("/api/deception/demo", json={"target": "api-demo.corp"})
    assert res.status_code == 200
    data = res.json()
    assert data["target"] == "api-demo.corp"
    assert data["total_triggers"] == 2
    assert len(data["triggers"]) == 2
