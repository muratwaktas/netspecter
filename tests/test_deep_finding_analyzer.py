"""
Unit and integration tests for NetSpecter Deep Finding Diagnostic & Remediation Engine
(netspecter.audit.deep_analyzer and deep_models).
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import pytest
from fastapi.testclient import TestClient

from netspecter.audit.deep_analyzer import DeepFindingAnalyzer
from netspecter.audit.deep_models import (
    ArchitectureLayer,
    AttackSimulationScenario,
    ComponentLocationType,
    DeepFindingDiagnostic,
    RemediationPlaybook,
    RootCauseAnalysis,
)
from netspecter.core.models import NetSpecterReport, RiskSeverity, WebFinding
from netspecter.dashboard.app import create_dashboard_app
from netspecter.dashboard.models import ScanProfile, ScanRequest
from netspecter.dashboard.storage import scan_storage


def test_deep_models_instantiation_and_serialization():
    """Verify deep models can be created and serialized properly."""
    diag = DeepFindingAnalyzer.analyze(
        {
            "title": "Blind SQL Injection in Product Filter",
            "url": "https://shop.example.com/api/v1/products?category=1",
            "parameter": "category",
            "severity": "CRITICAL",
            "evidence": "' OR 1=1 --",
            "description": "SQL syntax injected directly into the WHERE clause of product query.",
        }
    )

    assert isinstance(diag, DeepFindingDiagnostic)
    assert diag.finding_title == "Blind SQL Injection in Product Filter"
    assert diag.affected_component.name == "category"
    assert diag.affected_component.parameter_name == "category"
    assert diag.affected_component.location_type in (
        ComponentLocationType.QUERY_PARAM,
        ComponentLocationType.BODY_FIELD,
    )
    assert diag.affected_component.layer == ArchitectureLayer.DATA_PERSISTENCE
    assert diag.affected_component.architecture_layer == ArchitectureLayer.DATA_PERSISTENCE

    # RCA checks
    assert isinstance(diag.root_cause, RootCauseAnalysis)
    assert (
        "SQL" in diag.root_cause.flaw_summary
        or "veri tabanı" in diag.root_cause.flaw_summary.lower()
    )
    assert len(diag.root_cause.vulnerable_code_snippet) > 0

    # Attack Scenario checks
    assert isinstance(diag.attack_simulation, AttackSimulationScenario)
    assert isinstance(diag.attack_scenario, AttackSimulationScenario)
    assert len(diag.attack_simulation.attack_chain_steps) >= 3
    assert diag.attack_simulation.reproducible_curl.startswith("curl")
    assert "import requests" in diag.attack_simulation.python_poc_script

    # Remediation Playbook checks
    assert isinstance(diag.remediation_playbook, RemediationPlaybook)
    assert isinstance(diag.remediation, RemediationPlaybook)
    assert len(diag.remediation_playbook.code_patches) >= 3
    assert len(diag.remediation.framework_patches) >= 3
    assert len(diag.remediation_playbook.verification_checklist) >= 3

    # Serialization to dict
    diag_dict = diag.to_dict()
    assert isinstance(diag_dict, dict)
    assert "affected_component" in diag_dict
    assert "root_cause" in diag_dict
    assert "attack_simulation" in diag_dict
    assert "remediation_playbook" in diag_dict
    assert diag_dict["affected_component"]["name"] == "category"


def test_sqli_deep_analysis_details():
    """Verify SQLi specialized analysis generates proper code patches and attack steps."""
    diag = DeepFindingAnalyzer.analyze(
        {
            "title": "SQL Injection in Login Endpoint",
            "url": "https://api.example.com/auth/login",
            "parameter": "username",
            "severity": "CRITICAL",
            "evidence": "' OR '1'='1",
            "description": "Authentication bypass possible via unescaped username parameter.",
        }
    )

    assert diag.affected_component.name == "username"
    # Python patch should feature parameterized queries
    python_patch = diag.remediation_playbook.code_patches.get("python")
    assert python_patch is not None
    assert "cursor.execute" in python_patch.secure_code

    # WAF virtual patch should be present
    assert len(diag.remediation_playbook.waf_virtual_patch) > 0


def test_xss_deep_analysis_details():
    """Verify XSS specialized analysis maps to Frontend layer and appropriate sanitization."""
    diag = DeepFindingAnalyzer.analyze(
        {
            "title": "Reflected Cross-Site Scripting (XSS)",
            "url": "https://example.com/search?q=<script>alert(1)</script>",
            "parameter": "q",
            "severity": "HIGH",
            "evidence": "<script>alert(1)</script>",
            "description": "Search keyword reflected in DOM without HTML escaping.",
        }
    )

    assert diag.affected_component.layer == ArchitectureLayer.FRONTEND_DOM
    assert "XSS" in diag.root_cause.flaw_summary or "Script" in diag.root_cause.flaw_summary
    patches = list(diag.remediation_playbook.code_patches.values())
    assert any(
        "escape" in p.secure_code.lower() or "dompurify" in p.secure_code.lower() for p in patches
    )


def test_ssrf_deep_analysis_details():
    """Verify SSRF specialized analysis addresses internal IP calls and cloud metadata."""
    diag = DeepFindingAnalyzer.analyze(
        {
            "title": "Server-Side Request Forgery (SSRF)",
            "url": "https://example.com/fetch_avatar?url=http://169.254.169.254/latest/meta-data/",
            "parameter": "url",
            "severity": "CRITICAL",
            "evidence": "http://169.254.169.254/latest/meta-data/",
            "description": "Server fetches remote avatar directly without IP validation.",
        }
    )

    assert diag.affected_component.layer in (
        ArchitectureLayer.REVERSE_PROXY_WAF,
        ArchitectureLayer.APPLICATION_LOGIC,
    )
    assert (
        "169.254.169.254" in diag.attack_simulation.reproducible_curl
        or "ssrf" in diag.attack_simulation.attack_vector_name.lower()
    )
    patches = list(diag.remediation_playbook.code_patches.values())
    assert any(
        "is_private" in p.secure_code.lower() or "allowlist" in p.secure_code.lower()
        for p in patches
    )


def test_cmdi_deep_analysis_details():
    """Verify OS Command Injection generates safe exec patches without shell=True."""
    diag = DeepFindingAnalyzer.analyze(
        {
            "title": "OS Command Injection",
            "url": "https://router.local/tools/ping",
            "parameter": "ip",
            "severity": "CRITICAL",
            "evidence": "; cat /etc/passwd",
            "description": "Ping utility concatenates user IP directly into bash string.",
        }
    )

    assert diag.affected_component.layer == ArchitectureLayer.OS_HOST_SHELL
    patches = list(diag.remediation_playbook.code_patches.values())
    assert any(
        "shell=false" in p.secure_code.lower() or "subprocess.run([" in p.secure_code
        for p in patches
    )


def test_path_traversal_deep_analysis_details():
    """Verify Path Traversal analysis verifies path containment and basename checks."""
    diag = DeepFindingAnalyzer.analyze(
        {
            "title": "Arbitrary File Read / Path Traversal",
            "url": "https://example.com/download?file=../../../../etc/passwd",
            "parameter": "file",
            "severity": "HIGH",
            "evidence": "../../../../etc/passwd",
            "description": "Direct file access via unvalidated filename parameter.",
        }
    )

    assert diag.affected_component.layer in (
        ArchitectureLayer.APPLICATION_LOGIC,
        ArchitectureLayer.OS_HOST_SHELL,
    )
    patches = list(diag.remediation_playbook.code_patches.values())
    assert any("resolve()" in p.secure_code or "basename" in p.secure_code.lower() for p in patches)


def test_web_finding_integration():
    """Verify WebFinding attaches and caches deep analysis properly."""
    wf = WebFinding(
        title="IDOR Profile Access",
        url="https://test.local/profile?id=99",
        category="IDOR",
        severity=RiskSeverity.HIGH,
        parameter="id",
        evidence="Accessed user 99 without authentication",
        description="Broken object level authorization on user profile.",
    )

    # Initial deep_analysis is None
    assert wf.deep_analysis is None

    # Calling get_deep_analysis generates and caches it
    analysis = wf.get_deep_analysis()
    assert isinstance(analysis, DeepFindingDiagnostic)
    assert wf.deep_analysis is not None
    assert analysis.affected_component.name == "id"
    assert analysis.affected_component.parameter_name == "id"

    # Subsequent call returns the cached object
    analysis2 = wf.get_deep_analysis()
    assert analysis2 is analysis


@pytest.mark.asyncio
async def test_dashboard_deep_analysis_endpoints(tmp_path: Any):
    """Test dashboard REST endpoints for deep analysis."""
    scan_storage.clear()
    app = create_dashboard_app(storage_dir=tmp_path)
    client = TestClient(app)

    # 1. Test POST /api/findings/analyze with arbitrary finding
    resp = client.post(
        "/api/findings/analyze",
        json={
            "title": "SQL Injection in User Search",
            "url": "https://example.org/search?name=test",
            "parameter": "name",
            "severity": "HIGH",
            "evidence": "' UNION SELECT null, version() --",
            "description": "UNION-based SQL injection in search bar.",
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["finding_title"] == "SQL Injection in User Search"
    assert data["affected_component"]["name"] == "name"
    assert "root_cause" in data
    assert "attack_simulation" in data
    assert "remediation_playbook" in data

    # 2. Test GET /api/scans/{scan_id}/findings/{finding_id}/deep-analysis
    scan_id = "test-scan-001"
    req = ScanRequest(target="https://api.vuln.target", profile=ScanProfile.QUICK)
    await scan_storage.create_scan(scan_id, req)

    report = NetSpecterReport(
        report_id="test-rep-001",
        target="https://api.vuln.target",
        started_at=datetime.now(UTC),
    )
    finding = WebFinding(
        id="VULN-SQL-42",
        title="SQL Injection in Comment Loader",
        url="https://api.vuln.target/v1/comments?id=42",
        category="SQL Injection",
        severity=RiskSeverity.CRITICAL,
        parameter="id",
        evidence="' OR 1=1 --",
        description="SQL injection in comment loader.",
    )
    report.all_findings = [finding]
    await scan_storage.complete_scan(scan_id, report, duration_seconds=1.5)

    # Fetch deep analysis for finding by ID
    resp2 = client.get(f"/api/scans/{scan_id}/findings/VULN-SQL-42/deep-analysis")
    assert resp2.status_code == 200
    data2 = resp2.json()
    assert data2["finding_title"] == "SQL Injection in Comment Loader"
    assert data2["affected_component"]["name"] == "id"
    assert len(data2["remediation_playbook"]["code_patches"]) > 0

    # Fetch deep analysis for finding by index 0
    resp3 = client.get(f"/api/scans/{scan_id}/findings/0/deep-analysis")
    assert resp3.status_code == 200
    data3 = resp3.json()
    assert data3["finding_title"] == "SQL Injection in Comment Loader"

    # Invalid scan id -> 404
    resp_invalid_scan = client.get("/api/scans/non-existent/findings/0/deep-analysis")
    assert resp_invalid_scan.status_code == 404

    # Invalid finding index -> 404
    resp_invalid_finding = client.get(f"/api/scans/{scan_id}/findings/999/deep-analysis")
    assert resp_invalid_finding.status_code == 404
