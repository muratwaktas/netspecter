"""
Comprehensive Unit & Integration Test Suite for NetSpecter Supply Chain & CI/CD Security Engine.
Validates PwnRequest detection, inline script expression injections, unpinned third-party actions,
OIDC cloud federation trust overreach, dependency confusion, workflow hardening, REST API, and chaining.
"""

from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient
from typer.testing import CliRunner

from netspecter.cli.main import app as cli_app
from netspecter.core.models import RiskSeverity, WebFinding
from netspecter.dashboard.app import create_app
from netspecter.exploit.chaining import VulnerabilityChainingEngine
from netspecter.supplychain.dependency_confusion import DependencyConfusionAuditor
from netspecter.supplychain.engine import SupplyChainEngine
from netspecter.supplychain.models import (
    SupplyChainFindingType,
)
from netspecter.supplychain.oidc_auditor import OIDCAuditor
from netspecter.supplychain.workflow_auditor import WorkflowAuditor

runner = CliRunner()


def test_workflow_pwn_request_detection():
    vulnerable_workflow = """
name: CI PwnRequest Demo
on:
  pull_request_target:
    types: [opened, synchronize]

jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout PR Code
        uses: actions/checkout@v3
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - name: Run Tests
        run: npm test
"""
    analysis = WorkflowAuditor.audit_content(
        vulnerable_workflow, filename=".github/workflows/pr.yml"
    )
    assert analysis.has_pwn_request is True
    assert len(analysis.findings) >= 1

    pwn_finding = next(
        f for f in analysis.findings if f.vuln_type == SupplyChainFindingType.PWN_REQUEST
    )
    assert pwn_finding.severity == RiskSeverity.CRITICAL
    assert "PwnRequest" in pwn_finding.title
    assert "CWE-829" in pwn_finding.cwe_id

    web_f = pwn_finding.to_web_finding("test-repo")
    assert web_f.severity == RiskSeverity.CRITICAL
    assert "Supply Chain" in web_f.category


def test_workflow_script_injection_detection():
    vulnerable_script_wf = """
name: Issue Greeter
on:
  issues:
    types: [opened]

jobs:
  greet:
    runs-on: ubuntu-latest
    steps:
      - name: Echo Title
        run: |
          echo "Title of issue: ${{ github.event.issue.title }}"
"""
    analysis = WorkflowAuditor.audit_content(
        vulnerable_script_wf, filename=".github/workflows/issues.yml"
    )
    assert analysis.has_script_injection is True

    inj_finding = next(
        f for f in analysis.findings if f.vuln_type == SupplyChainFindingType.SCRIPT_INJECTION
    )
    assert inj_finding.severity == RiskSeverity.HIGH
    assert "Expression / Script Injection" in inj_finding.title
    assert "CWE-78" in inj_finding.cwe_id


def test_workflow_unpinned_actions_and_permissions():
    wf = """
name: Build App
on: [push]
permissions: write-all

jobs:
  build:
    runs-on: [self-hosted, linux]
    steps:
      - uses: actions/checkout@v3
      - uses: actions/setup-python@v4
      - run: env > build_env.txt
"""
    analysis = WorkflowAuditor.audit_content(wf, filename=".github/workflows/build.yml")
    assert analysis.unpinned_actions_count >= 2
    assert analysis.is_self_hosted is True

    # Check unpinned action
    unpinned = [
        f for f in analysis.findings if f.vuln_type == SupplyChainFindingType.UNPINNED_ACTION
    ]
    assert len(unpinned) >= 2

    # Check write-all permission
    token_f = next(
        f for f in analysis.findings if f.vuln_type == SupplyChainFindingType.POISONED_TOKEN
    )
    assert token_f.severity == RiskSeverity.HIGH

    # Check secrets exposure
    dump_f = next(
        f for f in analysis.findings if f.vuln_type == SupplyChainFindingType.SECRETS_EXPOSURE
    )
    assert dump_f.severity == RiskSeverity.HIGH


def test_oidc_auditor_aws_and_gcp():
    workflow_with_oidc = """
name: Deploy Cloud
on:
  pull_request:
    branches: [main]

jobs:
  deploy:
    runs-on: ubuntu-latest
    permissions:
      id-token: write
      contents: read
    steps:
      - name: Configure AWS
        uses: aws-actions/configure-aws-credentials@v2
        with:
          role-to-assume: arn:aws:iam::123456789012:role/ProductionDeployerRole
          aws-region: us-east-1
"""
    findings, risks = OIDCAuditor.audit_workflow_oidc(
        workflow_with_oidc, filename=".github/workflows/deploy.yml", repo_name="acme/api"
    )
    assert len(risks) >= 1
    aws_risk = next(r for r in risks if r.cloud_provider == "aws")
    assert "ProductionDeployerRole" in aws_risk.role_or_provider
    assert "assume-role-with-web-identity" in aws_risk.simulated_exploit_command

    # Hardened policy check
    policy = json.loads(aws_risk.hardened_policy_template)
    assert (
        policy["Statement"][0]["Condition"]["StringEquals"][
            "token.actions.githubusercontent.com:sub"
        ]
        == "repo:acme/api:ref:refs/heads/main"
    )

    # Finding on PR trigger
    assert any(f.vuln_type == SupplyChainFindingType.OIDC_CLOUD_TAKEOVER for f in findings)


def test_dependency_confusion_npm_and_pip(tmp_path: Path):
    package_json = """{
  "name": "my-corp-service",
  "dependencies": {
    "@acme/internal-auth-token": "^1.0.0",
    "express": "^4.18.2"
  }
}"""
    findings_npm, risks_npm = DependencyConfusionAuditor.audit_package_json(
        package_json, filename="package.json", npmrc_content=None
    )
    assert len(risks_npm) >= 1
    assert risks_npm[0].package_name == "@acme/internal-auth-token"
    assert "preinstall" in risks_npm[0].poc_payload_example
    assert "@acme:registry" in risks_npm[0].remediation_config

    reqs_txt = """--extra-index-url https://nexus.corp.internal/simple
corp-internal-vault==2.1.0
requests==2.31.0
"""
    findings_py, risks_py = DependencyConfusionAuditor.audit_python_dependencies(
        reqs_txt, filename="requirements.txt"
    )
    assert any(f.vuln_type == SupplyChainFindingType.DEPENDENCY_CONFUSION for f in findings_py)
    assert len(risks_py) >= 1
    assert risks_py[0].package_name == "corp-internal-vault"
    assert "setup.py" in risks_py[0].rce_vector


def test_supplychain_engine_repo_and_hardening(tmp_path: Path):
    # Setup mock repo structure
    wf_dir = tmp_path / ".github" / "workflows"
    wf_dir.mkdir(parents=True)

    wf_content = """name: CI Test
on: push
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3
      - run: echo "Hello world"
"""
    (wf_dir / "ci.yml").write_text(wf_content, encoding="utf-8")

    pkg_content = """{
  "name": "test-pkg",
  "dependencies": {
    "@corp/db-connector": "1.0.0"
  }
}"""
    (tmp_path / "package.json").write_text(pkg_content, encoding="utf-8")

    report = SupplyChainEngine.audit_repository(tmp_path)
    assert report.total_workflows_scanned == 1
    assert report.total_manifests_scanned == 1
    assert len(report.findings) >= 2
    assert ".npmrc" in report.remediations_generated

    # Test automatic workflow hardening
    hardened = SupplyChainEngine.generate_hardened_workflow(wf_content)
    assert "actions/checkout@ac593985615ec2ede58e132d2e21d2b1cbd6127c" in hardened
    assert "permissions:" in hardened
    assert "contents: read" in hardened


def test_supplychain_dashboard_api_endpoints():
    app = create_app()
    client = TestClient(app)

    # 1. Status
    res_status = client.get("/api/supplychain/status")
    assert res_status.status_code == 200
    data_status = res_status.json()
    assert data_status["status"] == "active"
    assert "PwnRequest" in str(data_status["supported_vectors"])

    # 2. Audit
    res_audit = client.get("/api/supplychain/audit")
    assert res_audit.status_code == 200

    # 3. Direct scan
    scan_payload = {
        "content": """name: API Scan
on:
  pull_request_target:
jobs:
  run:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3
        with:
          ref: ${{ github.event.pull_request.head.sha }}
""",
        "filename": ".github/workflows/test.yml",
        "repo_name": "corp/backend",
    }
    res_scan = client.post("/api/supplychain/scan", json=scan_payload)
    assert res_scan.status_code == 200
    data_scan = res_scan.json()
    assert data_scan["critical_count"] >= 1
    assert any("PwnRequest" in f["title"] for f in data_scan["findings"])

    # 4. Harden
    res_harden = client.post(
        "/api/supplychain/harden",
        json={"workflow_content": "uses: actions/checkout@v3"},
    )
    assert res_harden.status_code == 200
    assert "actions/checkout@" in res_harden.json()["hardened_workflow"]


def test_supplychain_vulnerability_chaining():
    findings = [
        WebFinding(
            id="f-pwn-1",
            title="PwnRequest: Untrusted Code Checkout via pull_request_target",
            severity=RiskSeverity.CRITICAL,
            category="Software Supply Chain",
            cwe_id="CWE-829",
            endpoint="ci://github.com/org/repo/.github/workflows/ci.yml",
            description="Workflow executes untrusted PR code with write credentials.",
        ),
        WebFinding(
            id="f-dep-1",
            title="Dependency Confusion: Unscoped Private Package '@corp/auth' Falling Back to Public npm",
            severity=RiskSeverity.HIGH,
            category="Software Supply Chain",
            cwe_id="CWE-427",
            endpoint="ci://github.com/org/repo/package.json",
            description="Internal package can be registered on public registry.",
        ),
    ]

    chains = VulnerabilityChainingEngine.correlate_findings(findings)
    assert len(chains) >= 2

    # Chain 26: PwnRequest to OIDC Cloud Takeover
    chain_pwn = next(c for c in chains if "pwnrequest" in c.chain_id.lower())
    assert chain_pwn.severity == RiskSeverity.CRITICAL
    assert chain_pwn.combined_cvss == 9.9
    assert "PwnRequest" in chain_pwn.title
    assert "T1195.002" in chain_pwn.chain_steps[0].technique
    assert "T1078.004" in chain_pwn.chain_steps[1].technique

    # Chain 27: Dependency Confusion to Build Runner Takeover
    chain_dep = next(c for c in chains if "dependency-confusion" in c.chain_id.lower())
    assert chain_dep.severity == RiskSeverity.CRITICAL
    assert chain_dep.combined_cvss == 9.6
    assert "Dependency Confusion" in chain_dep.title
    assert "T1195.001" in chain_dep.chain_steps[0].technique
    assert "T1552" in chain_dep.chain_steps[1].technique


def test_supplychain_cli_commands():
    # Help command
    res_help = runner.invoke(cli_app, ["supplychain", "--help"])
    assert res_help.exit_code == 0
    assert "PwnRequest" in res_help.stdout or "Audit" in res_help.stdout

    # Audit command
    res_scan = runner.invoke(cli_app, ["supplychain", "audit", str(Path("tests"))])
    assert res_scan.exit_code == 0
