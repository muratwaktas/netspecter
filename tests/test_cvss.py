"""
Unit tests for NetSpecter CVSS v3.1 Engine & Visual Radar Analytics.
"""

from __future__ import annotations

from netspecter.core.models import RiskSeverity, WebFinding
from netspecter.reporting.cvss import (
    AttackVector,
    CvssEngine,
    CvssSeverity,
    Scope,
    generate_radar_chart_svg,
)


def test_cvss_log4j_vulnerability():
    """Verify Log4j (CVE-2021-44228) calculates exact 10.0 Critical score (Scope Changed)."""
    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"
    metrics = CvssEngine.parse_vector(vector)

    assert metrics.base_score == 10.0
    assert metrics.severity == CvssSeverity.CRITICAL
    assert metrics.scope == Scope.CHANGED
    assert metrics.impact_score == 6.0
    assert metrics.exploitability_score == 3.9


def test_cvss_spring4shell_vulnerability():
    """Verify Spring4Shell (CVE-2022-22965) calculates exact 9.8 Critical score (Scope Unchanged)."""
    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    metrics = CvssEngine.parse_vector(vector)

    assert metrics.base_score == 9.8
    assert metrics.severity == CvssSeverity.CRITICAL
    assert metrics.scope == Scope.UNCHANGED
    assert metrics.impact_score == 5.9
    assert metrics.exploitability_score == 3.9


def test_cvss_medium_user_interaction():
    """Verify vector with required user interaction."""
    # Reflected XSS style
    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"
    metrics = CvssEngine.parse_vector(vector)

    assert metrics.base_score == 6.1
    assert metrics.severity == CvssSeverity.MEDIUM
    assert metrics.exploitability_score == 2.8


def test_cvss_low_and_zero_scores():
    """Verify Low severity and zero-impact vector calculation."""
    # Low vector
    low_vec = "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N"
    low_metrics = CvssEngine.parse_vector(low_vec)
    assert low_metrics.base_score == 3.1
    assert low_metrics.severity == CvssSeverity.LOW

    # Zero impact vector
    zero_vec = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"
    zero_metrics = CvssEngine.parse_vector(zero_vec)
    assert zero_metrics.base_score == 0.0
    assert zero_metrics.severity == CvssSeverity.NONE


def test_derive_from_findings():
    """Verify heuristic vector derivation from various finding types."""
    # 1. SQL Injection finding
    sqli = WebFinding(
        title="SQL Injection in /api/users",
        severity=RiskSeverity.CRITICAL,
        cwe_id="CWE-89",
        endpoint="/api/users",
    )
    sqli_cvss = CvssEngine.derive_from_finding(sqli)
    assert sqli_cvss.base_score >= 9.0
    assert sqli_cvss.av == AttackVector.NETWORK

    # 2. SSRF finding
    ssrf = WebFinding(
        title="Server-Side Request Forgery via Image Fetcher",
        severity=RiskSeverity.HIGH,
        cwe_id="CWE-918",
        endpoint="/fetch",
    )
    ssrf_cvss = CvssEngine.derive_from_finding(ssrf)
    assert ssrf_cvss.base_score == 8.6
    assert ssrf_cvss.scope == Scope.CHANGED

    # 3. Missing Security Header
    header = WebFinding(
        title="Missing Content-Security-Policy Header",
        severity=RiskSeverity.LOW,
        cwe_id="CWE-1021",
        endpoint="/",
    )
    hdr_cvss = CvssEngine.derive_from_finding(header)
    assert hdr_cvss.base_score == 3.1
    assert hdr_cvss.severity == CvssSeverity.LOW

    # 4. Explicit metadata vector takes priority
    explicit_finding = {
        "title": "Custom CVE Finding",
        "severity": "HIGH",
        "metadata": {
            "cvss_metrics": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"
        },
    }
    exp_cvss = CvssEngine.derive_from_finding(explicit_finding)
    assert exp_cvss.base_score == 10.0


def test_generate_radar_chart_svg():
    """Verify standalone SVG radar chart generation and XML validity."""
    radar_data = {
        "Perimeter Defense": 85.0,
        "Web App Security": 45.0,
        "Identity & Auth": 92.0,
        "Cryptography": 70.0,
        "Cloud Infrastructure": 60.0,
        "Patch Management": 30.0,
    }

    svg = generate_radar_chart_svg(radar_data, width=500, height=400, center_score=68.0)
    assert svg.startswith("<svg")
    assert svg.endswith("</svg>")
    assert "polygon points=" in svg
    assert "Perimeter Defense" in svg
    assert "85%" in svg
    assert "radarRadialGlow" in svg
