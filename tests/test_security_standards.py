"""
Unit tests for NetSpecter Enterprise Security Standards & Hardening Engine.
Tests standards definitions, compliance score calculation, and gap analysis.
"""

from __future__ import annotations

from netspecter.core.models import RiskSeverity, WebFinding
from netspecter.core.standards import (
    ENTERPRISE_SECURITY_STANDARDS,
    evaluate_standards_compliance,
)


def test_standards_catalog_integrity() -> None:
    assert len(ENTERPRISE_SECURITY_STANDARDS) >= 7
    rule_ids = {r.id for r in ENTERPRISE_SECURITY_STANDARDS}
    assert len(rule_ids) == len(ENTERPRISE_SECURITY_STANDARDS)

    for rule in ENTERPRISE_SECURITY_STANDARDS:
        assert rule.id.startswith("SEC-STD-")
        assert rule.title
        assert rule.description
        assert rule.requirement
        assert rule.remediation
        assert rule.owasp_mapping
        assert rule.cwe_id.startswith("CWE-")


def test_evaluate_standards_clean_application() -> None:
    report = evaluate_standards_compliance("https://secure.example.com", web_findings=[])
    assert report.total_rules == len(ENTERPRISE_SECURITY_STANDARDS)
    assert len(report.passed_rules) == report.total_rules
    assert len(report.failed_rules) == 0
    assert report.compliance_score_percent == 100.0
    assert len(report.findings) == 0


def test_evaluate_standards_with_vulnerabilities() -> None:
    mock_findings = [
        WebFinding(
            category="Broken Access Control",
            title="CORS Misconfiguration: Arbitrary Origin Reflected with Credentials",
            severity=RiskSeverity.HIGH,
            endpoint="https://vulnerable.example.com/api",
        ),
        WebFinding(
            category="Authentication Vulnerability",
            title="Critical JWT Vulnerability: 'none' Algorithm Allowed (CVE-2015-9235)",
            severity=RiskSeverity.CRITICAL,
            endpoint="https://vulnerable.example.com/api",
        ),
    ]

    report = evaluate_standards_compliance(
        "https://vulnerable.example.com", web_findings=mock_findings
    )
    assert report.compliance_score_percent < 100.0
    assert len(report.failed_rules) >= 2
    assert "SEC-STD-RBAC-01" in report.failed_rules
    assert "SEC-STD-AUTH-01" in report.failed_rules
    assert len(report.findings) >= 2
