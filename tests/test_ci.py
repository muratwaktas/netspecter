"""
Comprehensive unit and integration tests for netspecter.ci module.
Validates CI platform detection, gate policy evaluations, baseline delta comparisons,
GitHub Actions & GitLab formatters, pre-commit scanners, and CLI commands.
"""

from __future__ import annotations

import json

from typer.testing import CliRunner

from netspecter.ci.context import CIPlatform, detect_ci_context
from netspecter.ci.evaluator import SecurityGateEvaluator
from netspecter.ci.formatters import GitHubFormatter, GitLabFormatter
from netspecter.ci.models import (
    GateEvaluationResult,
    GatePolicy,
    PipelineAction,
    PolicyViolation,
)
from netspecter.ci.precommit import (
    run_precommit_scan,
)
from netspecter.cli.main import app
from netspecter.core.models import (
    HostFinding,
    NetSpecterReport,
    PortService,
    RiskSeverity,
    WebFinding,
)
from netspecter.crypto.models import (
    CipherSuiteStrength,
    TlsAuditReport,
    TlsCipherFinding,
)
from netspecter.secrets.models import SecretCategory, SecretFinding, SecretScanReport

runner = CliRunner()


# ============================================================================
# 1. CI Platform Context Detection Tests
# ============================================================================


def test_detect_ci_context_local(monkeypatch):
    """Verifies that without CI environment variables, LOCAL context is detected."""
    for key in [
        "CI",
        "CONTINUOUS_INTEGRATION",
        "GITHUB_ACTIONS",
        "GITLAB_CI",
        "TF_BUILD",
        "JENKINS_URL",
        "CIRCLECI",
        "TRAVIS",
        "BITBUCKET_COMMIT",
        "BITBUCKET_BUILD_NUMBER",
    ]:
        monkeypatch.delenv(key, raising=False)

    ctx = detect_ci_context()
    assert ctx.platform == CIPlatform.LOCAL
    assert ctx.is_ci is False
    assert ctx.is_pull_request is False


def test_detect_ci_context_github_actions_pr(monkeypatch):
    """Verifies GitHub Actions Pull Request context detection."""
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_REPOSITORY", "acme/web-service")
    monkeypatch.setenv("GITHUB_REF", "refs/pull/42/merge")
    monkeypatch.setenv("GITHUB_SHA", "abcdef1234567890")
    monkeypatch.setenv("GITHUB_RUN_ID", "987654")
    monkeypatch.setenv("GITHUB_ACTOR", "octocat")

    ctx = detect_ci_context()
    assert ctx.platform == CIPlatform.GITHUB_ACTIONS
    assert ctx.is_ci is True
    assert ctx.is_pull_request is True
    assert ctx.pr_number == 42
    assert ctx.repo == "acme/web-service"
    assert ctx.commit_sha == "abcdef1234567890"
    assert ctx.build_id == "987654"
    assert ctx.actor == "octocat"


def test_detect_ci_context_gitlab_ci_mr(monkeypatch):
    """Verifies GitLab CI Merge Request context detection."""
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    monkeypatch.setenv("GITLAB_CI", "true")
    monkeypatch.setenv("CI_PROJECT_PATH", "security/portal")
    monkeypatch.setenv("CI_MERGE_REQUEST_IID", "88")
    monkeypatch.setenv("CI_COMMIT_SHA", "1122334455")
    monkeypatch.setenv("CI_PIPELINE_ID", "554433")
    monkeypatch.setenv("GITLAB_USER_LOGIN", "secdev")

    ctx = detect_ci_context()
    assert ctx.platform == CIPlatform.GITLAB_CI
    assert ctx.is_ci is True
    assert ctx.is_pull_request is True
    assert ctx.pr_number == 88
    assert ctx.repo == "security/portal"
    assert ctx.commit_sha == "1122334455"
    assert ctx.build_id == "554433"


def test_detect_ci_context_azure_devops(monkeypatch):
    """Verifies Azure DevOps pipeline context detection."""
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    monkeypatch.delenv("GITLAB_CI", raising=False)
    monkeypatch.setenv("TF_BUILD", "True")
    monkeypatch.setenv("BUILD_BUILDID", "4321")
    monkeypatch.setenv("BUILD_SOURCEVERSION", "feeeddcc")

    ctx = detect_ci_context()
    assert ctx.platform == CIPlatform.AZURE_DEVOPS
    assert ctx.is_ci is True
    assert ctx.build_id == "4321"


def test_detect_ci_context_jenkins(monkeypatch):
    """Verifies Jenkins pipeline context detection."""
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    monkeypatch.delenv("GITLAB_CI", raising=False)
    monkeypatch.delenv("TF_BUILD", raising=False)
    monkeypatch.setenv("JENKINS_URL", "https://jenkins.corp.internal")
    monkeypatch.setenv("BUILD_NUMBER", "102")

    ctx = detect_ci_context()
    assert ctx.platform == CIPlatform.JENKINS
    assert ctx.is_ci is True
    assert ctx.build_id == "102"


# ============================================================================
# 2. Gate Policy YAML & Serialization Tests
# ============================================================================


def test_gate_policy_yaml_roundtrip():
    """Verifies parsing and serialization of YAML GatePolicy."""
    yaml_text = """
name: "Custom PCI-DSS Gate"
fail_on_severity: "critical"
warn_on_severity: "high"
max_critical: 0
max_high: 2
max_medium: 15
block_on_secrets: true
block_on_broken_tls: true
prohibited_cwe_ids:
  - "CWE-89"
  - "CWE-79"
prohibited_ports:
  - 21
  - 23
"""
    policy = GatePolicy.from_yaml(yaml_text)
    assert policy.name == "Custom PCI-DSS Gate"
    assert policy.fail_on_severity == RiskSeverity.CRITICAL
    assert policy.max_high == 2
    assert "CWE-89" in policy.prohibited_cwe_ids
    assert 21 in policy.prohibited_ports

    dumped = policy.to_yaml()
    assert "Custom PCI-DSS Gate" in dumped
    assert "CWE-89" in dumped


# ============================================================================
# 3. Security Gate Evaluator Tests
# ============================================================================


def test_evaluator_clean_report_passes():
    """Verifies that an audit report with zero issues cleanly passes the gate."""
    report = NetSpecterReport(target="https://safe.corp")
    policy = GatePolicy()
    evaluator = SecurityGateEvaluator(policy=policy)

    result = evaluator.evaluate(report)
    assert result.passed is True
    assert result.exit_code == 0
    assert result.action == PipelineAction.PASS
    assert len(result.violations) == 0


def test_evaluator_fails_on_critical_finding():
    """Verifies that exceeding the max critical findings threshold blocks the pipeline."""
    finding = WebFinding(
        rule_id="xss-reflected",
        title="Reflected XSS",
        severity=RiskSeverity.CRITICAL,
        target_url="https://target.corp/search?q=test",
        cwe_id="CWE-79",
        owasp_category="A03:2021-Injection",
        evidence="<script>alert(1)</script>",
    )
    report = NetSpecterReport(
        target="https://target.corp",
        web_audit=type("DummyAudit", (), {"findings": [finding]})(),
    )

    policy = GatePolicy(max_critical=0)
    evaluator = SecurityGateEvaluator(policy=policy)
    result = evaluator.evaluate(report)

    assert result.passed is False
    assert result.exit_code == 1
    assert result.action == PipelineAction.FAIL
    assert any("max_critical threshold exceeded" in v.message for v in result.violations)


def test_evaluator_prohibited_cwe_triggers_violation():
    """Verifies that finding with a prohibited CWE triggers an immediate gate failure."""
    finding = WebFinding(
        rule_id="sqli-blind",
        title="Blind SQL Injection",
        severity=RiskSeverity.HIGH,
        target_url="https://target.corp/api/user?id=1",
        cwe_id="CWE-89",
        owasp_category="A03:2021-Injection",
    )
    report = NetSpecterReport(
        target="https://target.corp",
        web_audit=type("DummyAudit", (), {"findings": [finding]})(),
    )

    policy = GatePolicy(
        fail_on_severity=RiskSeverity.CRITICAL,  # Normally HIGH wouldn't fail threshold
        max_high=10,
        prohibited_cwe_ids=["CWE-89"],
    )
    evaluator = SecurityGateEvaluator(policy=policy)
    result = evaluator.evaluate(report)

    assert result.passed is False
    assert result.exit_code == 1
    assert any(v.rule is not None and "prohibited_cwe" in v.rule for v in result.violations)


def test_evaluator_prohibited_open_ports():
    """Verifies that an open insecure port (e.g. Telnet 23) triggers a gate failure."""
    port_finding = HostFinding(
        host="target.corp",
        ip="192.168.1.50",
        open_ports=[
            PortService(port=23, protocol="tcp", state="open", service="telnet"),
            PortService(port=443, protocol="tcp", state="open", service="https"),
        ],
    )
    report = NetSpecterReport(
        target="target.corp",
        hosts=[port_finding],
    )

    policy = GatePolicy(prohibited_ports=[23, 21])
    evaluator = SecurityGateEvaluator(policy=policy)
    result = evaluator.evaluate(report)

    assert result.passed is False
    assert any(v.rule is not None and "prohibited_port" in v.rule for v in result.violations)


def test_evaluator_secrets_detection():
    """Verifies that active secrets trigger gate failure when block_on_secrets is true."""
    secret = SecretFinding(
        rule_name="aws_access_key",
        category=SecretCategory.CLOUD_CREDENTIAL,
        severity=RiskSeverity.CRITICAL,
        source_url="https://target.corp/config.js",
        raw_secret="AKIA1234567890EXAMPLE",
        masked_secret="AKIA...MPLE",
        entropy=4.2,
        line_number=14,
        cwe_id="CWE-798",
    )
    report = NetSpecterReport(
        target="https://target.corp",
        secret_report=SecretScanReport(
            target="https://target.corp",
            findings=[secret],
        ),
    )

    policy = GatePolicy(block_on_secrets=True)
    evaluator = SecurityGateEvaluator(policy=policy)
    result = evaluator.evaluate(report)

    assert result.passed is False
    assert any(v.rule is not None and "exposed_secret" in v.rule for v in result.violations)


def test_evaluator_broken_tls():
    """Verifies that broken/insecure cipher suites fail the gate when block_on_broken_tls is true."""
    broken_cipher = TlsCipherFinding(
        cipher_suite="TLS_RSA_WITH_RC4_128_SHA",
        protocol_version="TLSv1.0",
        strength=CipherSuiteStrength.BROKEN,
        risk_severity=RiskSeverity.HIGH,
        vulnerabilities=["RC4", "BEAST"],
    )
    tls_report = TlsAuditReport(
        target_host="target.corp",
        target_port=443,
        ciphers=[broken_cipher],
        insecure_ciphers_count=1,
    )
    report = NetSpecterReport(
        target="https://target.corp",
        tls_audit=tls_report,
    )

    policy = GatePolicy(block_on_broken_tls=True)
    evaluator = SecurityGateEvaluator(policy=policy)
    result = evaluator.evaluate(report)

    assert result.passed is False
    assert any(v.rule is not None and "broken_tls" in v.rule for v in result.violations)


def test_evaluator_baseline_comparison_only_break_on_new():
    """Verifies delta gating: existing baseline findings do not break build if no new findings introduced."""
    existing_finding = WebFinding(
        rule_id="legacy-finding",
        title="Legacy CSRF issue",
        severity=RiskSeverity.CRITICAL,
        target_url="https://target.corp/profile",
        cwe_id="CWE-352",
    )
    baseline_report = NetSpecterReport(
        target="https://target.corp",
        web_audit=type("DummyAudit", (), {"findings": [existing_finding]})(),
    )
    current_report = NetSpecterReport(
        target="https://target.corp",
        web_audit=type("DummyAudit", (), {"findings": [existing_finding]})(),
    )

    policy = GatePolicy(
        max_critical=0,
        only_break_on_new_findings=True,
    )
    evaluator = SecurityGateEvaluator(policy=policy)
    result = evaluator.evaluate(current_report, baseline_report)

    assert result.passed is True
    assert result.exit_code == 0
    assert result.new_findings_count == 0
    assert result.baseline_findings_count == 1


def test_evaluator_baseline_fails_when_new_finding_introduced():
    """Verifies delta gating fails when a new vulnerability is introduced on top of baseline."""
    existing_finding = WebFinding(
        rule_id="legacy-finding",
        title="Legacy CSRF issue",
        severity=RiskSeverity.CRITICAL,
        target_url="https://target.corp/profile",
    )
    new_finding = WebFinding(
        rule_id="new-sqli",
        title="New SQL Injection",
        severity=RiskSeverity.CRITICAL,
        target_url="https://target.corp/orders",
        cwe_id="CWE-89",
    )

    baseline_report = NetSpecterReport(
        target="https://target.corp",
        web_audit=type("DummyAudit", (), {"findings": [existing_finding]})(),
    )
    current_report = NetSpecterReport(
        target="https://target.corp",
        web_audit=type("DummyAudit", (), {"findings": [existing_finding, new_finding]})(),
    )

    policy = GatePolicy(
        max_critical=0,
        only_break_on_new_findings=True,
    )
    evaluator = SecurityGateEvaluator(policy=policy)
    result = evaluator.evaluate(current_report, baseline_report)

    assert result.passed is False
    assert result.exit_code == 1
    assert result.new_findings_count == 1


# ============================================================================
# 4. Formatters Tests (GitHub Actions & GitLab SAST)
# ============================================================================


def test_github_formatter_pr_comment_structure():
    """Verifies generated GitHub PR comment contains status badge, tables, and policy summary."""
    eval_result = GateEvaluationResult(
        passed=False,
        action=PipelineAction.FAIL,
        exit_code=1,
        total_findings=3,
        critical_count=1,
        high_count=2,
    )
    eval_result.violations.append(
        PolicyViolation(
            rule_name="max_critical",
            severity=RiskSeverity.CRITICAL,
            message="Found 1 critical issue(s), limit is 0",
        )
    )

    formatter = GitHubFormatter()
    comment = formatter.format_pr_comment(eval_result)

    assert "## 🚫 NetSpecter Security Gate: FAILED" in comment
    assert "| **Status** | 🚫 **FAIL (Build Blocked)** |" in comment
    assert "Found 1 critical issue(s)" in comment
    assert "NetSpecter DevSecOps Suite" in comment


def test_github_actions_annotations(capsys):
    """Verifies that GitHub Actions workflow annotations ::error are emitted."""
    eval_result = GateEvaluationResult(
        passed=False,
        action=PipelineAction.FAIL,
        exit_code=1,
    )
    eval_result.violations.append(
        PolicyViolation(
            rule_name="cwe_block",
            severity=RiskSeverity.CRITICAL,
            message="CWE-89 is forbidden",
        )
    )

    formatter = GitHubFormatter()
    formatter.emit_workflow_annotations(eval_result)
    captured = capsys.readouterr()
    assert "::error title=NetSpecter Security Gate::[cwe_block] CWE-89 is forbidden" in captured.out


def test_gitlab_formatter_sast_schema(tmp_path):
    """Verifies that GitLab SAST report conforms to expected structure."""
    finding = WebFinding(
        rule_id="xss-reflected",
        title="Reflected XSS",
        severity=RiskSeverity.HIGH,
        target_url="https://app.corp/search",
        cwe_id="CWE-79",
        owasp_category="A03:2021-Injection",
    )
    report = NetSpecterReport(
        target="https://app.corp",
        web_audit=type("DummyAudit", (), {"findings": [finding]})(),
    )

    formatter = GitLabFormatter()
    sast = formatter.format_sast_report(report)

    assert sast["version"] == "15.0.0"
    assert "vulnerabilities" in sast
    assert len(sast["vulnerabilities"]) == 1
    v = sast["vulnerabilities"][0]
    assert v["name"] == "Reflected XSS"
    assert v["severity"] == "High"
    assert any(c["value"] == "CWE-79" for c in v["identifiers"])

    # Test file saving
    out_file = tmp_path / "gl-sast.json"
    formatter.save_sast_report(report, out_file)
    assert out_file.exists()
    loaded = json.loads(out_file.read_text(encoding="utf-8"))
    assert loaded["version"] == "15.0.0"


# ============================================================================
# 5. Pre-commit Scan Tests
# ============================================================================


def test_precommit_scan_clean_files(tmp_path):
    """Verifies pre-commit scan on safe source files passes cleanly."""
    safe_file = tmp_path / "app.py"
    safe_file.write_text("print('Hello world from secure app!')\n", encoding="utf-8")

    result = run_precommit_scan(files=[safe_file])
    assert result.passed is True
    assert result.exit_code == 0
    assert result.files_scanned == 1
    assert len(result.violations) == 0


def test_precommit_scan_blocks_sensitive_filename(tmp_path):
    """Verifies pre-commit scan blocks committing prohibited files like .env or id_rsa."""
    env_file = tmp_path / ".env"
    env_file.write_text("DATABASE_URL=postgres://user:pass@localhost/db\n", encoding="utf-8")

    result = run_precommit_scan(files=[env_file])
    assert result.passed is False
    assert result.exit_code == 1
    assert any("prohibited_sensitive_file" in v.rule_name for v in result.violations)


def test_precommit_scan_detects_hardcoded_secret(tmp_path):
    """Verifies pre-commit scan detects AWS credentials or private keys in code files."""
    code_file = tmp_path / "deploy.py"
    code_file.write_text(
        'AWS_SECRET = "AKIA1234567890ABCDEF"\n'
        'GITHUB_TOKEN = "ghp_123456789012345678901234567890123456"\n',
        encoding="utf-8",
    )

    result = run_precommit_scan(files=[code_file])
    assert result.passed is False
    assert result.exit_code == 1
    assert len(result.violations) >= 1
    assert any(
        "aws" in v.rule_name.lower() or "github" in v.rule_name.lower() for v in result.violations
    )


def test_precommit_scan_ignores_binaries(tmp_path):
    """Verifies pre-commit scan ignores binary images and compiled assets."""
    png_file = tmp_path / "logo.png"
    png_file.write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR...")

    result = run_precommit_scan(files=[png_file])
    assert result.passed is True
    assert result.files_scanned == 0


# ============================================================================
# 6. CLI Command Tests
# ============================================================================


def test_cli_ci_help():
    """Verifies that 'netspecter ci --help' lists all subcommands."""
    result = runner.invoke(app, ["ci", "--help"])
    assert result.exit_code == 0
    assert "gate" in result.output
    assert "pre-commit" in result.output
    assert "init" in result.output
    assert "scan" in result.output


def test_cli_ci_init(tmp_path):
    """Verifies 'netspecter ci init' generates boilerplate configuration files."""
    result = runner.invoke(app, ["ci", "init", "--provider", "all", "--dir", str(tmp_path)])
    assert result.exit_code == 0

    assert (tmp_path / ".netspecter-gate.yaml").exists()
    assert (tmp_path / ".pre-commit-config.yaml").exists()
    assert (tmp_path / ".github" / "workflows" / "netspecter-security.yml").exists()
    assert (tmp_path / ".gitlab-ci-netspecter.yml").exists()


def test_cli_ci_gate_passing(tmp_path):
    """Verifies 'netspecter ci gate' command against a clean report returns 0."""
    clean_rep = NetSpecterReport(target="https://clean.corp")
    rep_path = tmp_path / "clean-report.json"
    rep_path.write_text(clean_rep.model_dump_json(), encoding="utf-8")

    result = runner.invoke(app, ["ci", "gate", "--report", str(rep_path)])
    assert result.exit_code == 0
    assert "PASSED" in result.output


def test_cli_ci_gate_failing(tmp_path):
    """Verifies 'netspecter ci gate' command against a vulnerable report returns 1."""
    finding = WebFinding(
        rule_id="sqli",
        title="SQL Injection",
        severity=RiskSeverity.CRITICAL,
        target_url="https://vuln.corp/search",
        cwe_id="CWE-89",
    )
    vuln_rep = NetSpecterReport(
        target="https://vuln.corp",
        web_audit=type("DummyAudit", (), {"findings": [finding]})(),
    )
    rep_path = tmp_path / "vuln-report.json"
    rep_path.write_text(vuln_rep.model_dump_json(), encoding="utf-8")

    result = runner.invoke(app, ["ci", "gate", "--report", str(rep_path)])
    assert result.exit_code == 1
    assert "FAILED" in result.output


def test_cli_ci_precommit_clean(tmp_path):
    """Verifies 'netspecter ci pre-commit' on safe file exits with 0."""
    safe_file = tmp_path / "test.txt"
    safe_file.write_text("Safe text content", encoding="utf-8")

    result = runner.invoke(app, ["ci", "pre-commit", str(safe_file)])
    assert result.exit_code == 0
    assert "PASSED" in result.output
