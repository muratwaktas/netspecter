"""
Comprehensive tests for NetSpecter Threat Intelligence, Typosquatting & Breach Exposure Suite.
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from netspecter.cli.main import app as main_app
from netspecter.dashboard.app import create_app
from netspecter.intel.breach import BreachIntelligenceEngine
from netspecter.intel.models import (
    PermutationRisk,
    PermutedDomain,
    TyposquatType,
)
from netspecter.intel.ransomware import RansomwareThreatEngine
from netspecter.intel.typosquat import TyposquatEngine

runner = CliRunner()


@pytest.fixture
def client(tmp_path):
    app = create_app(storage_dir=tmp_path)
    return TestClient(app)


# =============================================================================
# 1. TyposquatEngine Tests
# =============================================================================


def test_typosquat_split_domain():
    engine = TyposquatEngine()
    stem, tld = engine.split_domain("https://example.com/login")
    assert stem == "example"
    assert tld == "com"

    stem, tld = engine.split_domain("sub.target.co.uk")
    assert stem == "sub.target.co"
    assert tld == "uk"


def test_typosquat_permutation_generation():
    engine = TyposquatEngine()
    perms = engine.generate_permutations("corp.com", max_candidates=100)
    assert len(perms) > 0

    types = {p.permutation_type for p in perms}
    # Check diverse adversarial categories
    assert TyposquatType.HOMOGLYPH in types
    assert TyposquatType.BITSQUATTING in types
    assert TyposquatType.OMISSION in types
    assert TyposquatType.REPETITION in types
    assert TyposquatType.TRANSPOSITION in types
    assert TyposquatType.REPLACEMENT in types
    assert TyposquatType.SUBDOMAIN_HYPHEN in types
    assert TyposquatType.TLD_SWAP in types


def test_typosquat_risk_assessment():
    engine = TyposquatEngine()
    perm_clean = PermutedDomain(
        domain="unregistered.com",
        permutation_type=TyposquatType.OMISSION,
        original_domain="target.com",
        is_registered=False,
    )
    score, risk, _ = engine.assess_risk(perm_clean)
    assert score == 0
    assert risk == PermutationRisk.INFO

    perm_active = PermutedDomain(
        domain="target-login.com",
        permutation_type=TyposquatType.SUBDOMAIN_HYPHEN,
        original_domain="target.com",
        is_registered=True,
        has_active_mail=True,
        has_active_web=True,
    )
    score, risk, threat = engine.assess_risk(perm_active)
    assert score >= 80
    assert risk == PermutationRisk.CRITICAL
    assert "MX" in threat or "login" in threat


@pytest.mark.asyncio
async def test_typosquat_audit_mocked(monkeypatch):
    engine = TyposquatEngine(concurrency=5, timeout=1.0)

    # Mock DNS resolution
    async def mock_dns(domain: str):
        if "ybank" in domain or "bank" in domain:
            return True, ["198.51.100.42"]
        return False, []

    monkeypatch.setattr(engine, "resolve_dns_record", mock_dns)

    report = await engine.audit_domain("mybank.com", max_candidates=30)
    assert report.target_domain == "mybank.com"
    assert report.total_permutations_generated > 0
    assert report.total_registered_domains >= 1


# =============================================================================
# 2. BreachIntelligenceEngine Tests
# =============================================================================


@pytest.mark.asyncio
async def test_k_anonymity_password_offline_fallback():
    engine = BreachIntelligenceEngine(timeout=1.0)
    # Testing known common password ("password" has SHA1 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8)
    res = await engine.verify_password_k_anonymity("password")
    assert res.sha1_prefix == "5BAA6"
    assert res.is_pwned is True
    assert res.leak_count > 0
    assert res.risk_severity in ("HIGH", "CRITICAL")


@pytest.mark.asyncio
async def test_k_anonymity_safe_password():
    engine = BreachIntelligenceEngine(timeout=1.0)
    res = await engine.verify_password_k_anonymity("")
    assert res.is_pwned is False
    assert res.leak_count == 0


def test_breach_search_curated():
    engine = BreachIntelligenceEngine()
    res = engine.search_breaches("admin@linkedin.com")
    assert res.is_pwned is True
    assert res.breach_count >= 1
    assert any("LinkedIn" in b.source_name for b in res.breaches)
    assert "Passwords" in res.exposed_data_classes


def test_breach_search_synthetic():
    engine = BreachIntelligenceEngine()
    res = engine.search_breaches("secops@corp-internal.com")
    assert res.is_pwned is True
    assert res.breach_count >= 1
    assert "Email addresses" in res.exposed_data_classes


# =============================================================================
# 3. RansomwareThreatEngine Tests
# =============================================================================


def test_ransomware_correlation_critical_hit():
    engine = RansomwareThreatEngine()
    # Test Citrix Bleed and Cisco ASA known cartels
    correlation = engine.correlate_target_cves(
        target="10.0.0.1",
        detected_cve_ids=["CVE-2023-4966", "CVE-2023-20269"],
        cisa_kev_ids=["CVE-2023-4966"],
    )
    assert correlation.total_associated_threat_actors >= 2
    actor_names = [a.actor_name for a in correlation.matched_ransomware_groups]
    assert any("LockBit" in name for name in actor_names)
    assert any("Akira" in name for name in actor_names)
    assert correlation.ransomware_exposure_score >= 8.0
    assert "CRITICAL" in correlation.urgency_recommendation


def test_ransomware_correlation_clean():
    engine = RansomwareThreatEngine()
    correlation = engine.correlate_target_cves(
        target="10.0.0.1",
        detected_cve_ids=["CVE-1999-0001"],
    )
    assert correlation.total_associated_threat_actors == 0
    assert correlation.ransomware_exposure_score == 0.0
    assert (
        "CLEAN" in correlation.urgency_recommendation
        or "MODERATE" in correlation.urgency_recommendation
    )


def test_ransomware_get_all_campaigns():
    engine = RansomwareThreatEngine()
    campaigns = engine.get_all_campaigns()
    assert len(campaigns) >= 5
    ids = {c.actor_id for c in campaigns}
    assert "ACTOR-LOCKBIT-3" in ids
    assert "ACTOR-AKIRA" in ids
    assert "ACTOR-CL0P" in ids


# =============================================================================
# 4. CLI Command Tests
# =============================================================================


def test_cli_intel_actors():
    result = runner.invoke(main_app, ["intel", "actors"])
    assert result.exit_code == 0
    assert "LockBit" in result.output
    assert "Akira" in result.output


def test_cli_intel_breach_curated():
    result = runner.invoke(main_app, ["intel", "breach", "user@adobe.com"])
    assert result.exit_code == 0
    assert "Adobe" in result.output or "EXPOSED" in result.output


def test_cli_intel_breach_password():
    result = runner.invoke(main_app, ["intel", "breach", "dummy", "-p", "password"])
    assert result.exit_code == 0
    assert "COMPROMISED CREDENTIAL" in result.output or "Prefix" in result.output


def test_cli_intel_ransomware():
    result = runner.invoke(
        main_app,
        ["intel", "ransomware", "edge-router.corp", "--cve", "CVE-2023-4966"],
    )
    assert result.exit_code == 0
    assert "LockBit" in result.output
    assert "CVE-2023-4966" in result.output


# =============================================================================
# 5. REST API Endpoint Tests
# =============================================================================


def test_api_intel_actors(client):
    res = client.get("/api/intel/actors")
    assert res.status_code == 200
    data = res.json()
    assert isinstance(data, list)
    assert len(data) >= 5


def test_api_intel_breach_query(client):
    res = client.post("/api/intel/breach", json={"query": "dropbox.com"})
    assert res.status_code == 200
    data = res.json()
    assert data["is_pwned"] is True
    assert data["breach_count"] >= 1


def test_api_intel_correlate(client):
    res = client.post(
        "/api/intel/correlate",
        json={"target": "gateway.corp", "cve_ids": ["CVE-2023-34362"]},  # Cl0p MOVEit
    )
    assert res.status_code == 200
    data = res.json()
    assert data["total_associated_threat_actors"] >= 1
    actors = [a["actor_name"] for a in data["matched_ransomware_groups"]]
    assert any("Cl0p" in a for a in actors)
