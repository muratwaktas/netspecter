"""
NetSpecter CVE & Threat Intelligence Test Suite.
Tests CPE 2.3 normalization, semantic version range evaluation, embedded threat catalog,
CISA KEV / EPSS weaponization queries, CLI commands, and Dashboard REST endpoints.
"""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from netspecter.cli.commands.cve import app as cve_app
from netspecter.core.models import RiskSeverity
from netspecter.cve.cpe_engine import CpeEngine
from netspecter.cve.database import CveDatabase
from netspecter.cve.feed_sync import FeedSyncEngine
from netspecter.cve.version_matcher import VersionMatcher
from netspecter.dashboard.app import create_app

runner = CliRunner(env={"COLUMNS": "160"})


# =============================================================================
# 1. VersionMatcher Unit Tests
# =============================================================================


def test_version_matcher_semver_comparisons() -> None:
    # Basic operator checks
    assert VersionMatcher.matches("2.4.49", "==2.4.49")
    assert VersionMatcher.matches("2.4.49", "<=2.4.49")
    assert VersionMatcher.matches("2.4.48", "<2.4.49")
    assert not VersionMatcher.matches("2.4.50", "<2.4.49")
    assert VersionMatcher.matches("2.4.51", ">2.4.49")
    assert VersionMatcher.matches("2.4.50", ">=2.4.49")
    assert VersionMatcher.matches("2.4.49", "!=2.4.50")
    assert not VersionMatcher.matches("2.4.50", "!=2.4.50")


def test_version_matcher_openssh_patch_levels() -> None:
    # OpenSSH style versions with 'p' patch levels
    expr = ">=8.5p1, <9.8p1"
    assert VersionMatcher.matches("8.5p1", expr)
    assert VersionMatcher.matches("8.9p1", expr)
    assert VersionMatcher.matches("9.2p1", expr)
    assert VersionMatcher.matches("9.7p1", expr)
    assert not VersionMatcher.matches("9.8p1", expr)
    assert not VersionMatcher.matches("9.9p1", expr)
    assert not VersionMatcher.matches("8.4p1", expr)


def test_version_matcher_hyphen_and_wildcard_ranges() -> None:
    assert VersionMatcher.matches("2.4.41", "2.4.0 - 2.4.49")
    assert VersionMatcher.matches("2.4.49", "2.4.0 - 2.4.49")
    assert not VersionMatcher.matches("2.4.50", "2.4.0 - 2.4.49")

    assert VersionMatcher.matches("1.20.0", "*")
    assert VersionMatcher.matches("anything", "any")
    assert not VersionMatcher.matches(None, ">=1.0.0")
    assert not VersionMatcher.matches("1.0.0", None)


def test_version_matcher_tokenization_edge_cases() -> None:
    assert VersionMatcher.parse_version_tuple("v2.4.41-ubuntu0.1") == (2, 4, 41, "ubuntu", 0, 1)
    assert VersionMatcher.parse_version_tuple("") == (0,)
    assert VersionMatcher.compare_versions("1.0", "1.0.0") == 0
    assert VersionMatcher.compare_versions("1.1", "1.0.9") == 1
    assert VersionMatcher.compare_versions("8.5", "8.5p1") == -1


# =============================================================================
# 2. CpeEngine Unit Tests
# =============================================================================


def test_cpe_engine_clean_version() -> None:
    assert CpeEngine.clean_version("2.4.41 (Ubuntu)") == "2.4.41"
    assert CpeEngine.clean_version("8.9p1-3ubuntu0.10") == "8.9p1"
    assert CpeEngine.clean_version("nginx/1.18.0-1~deb10u1") == "1.18.0"
    assert CpeEngine.clean_version(None) is None
    assert CpeEngine.clean_version("unknown") is None


def test_cpe_engine_infer_cpe_known_products() -> None:
    cpe_nginx = CpeEngine.infer_cpe(service_name="http", product="nginx", version="1.18.0")
    assert cpe_nginx is not None
    assert cpe_nginx.vendor == "nginx"
    assert cpe_nginx.product == "nginx"
    assert cpe_nginx.version == "1.18.0"
    assert cpe_nginx.to_uri() == "cpe:2.3:a:nginx:nginx:1.18.0:*:*:*:*:*:*:*"

    cpe_ssh = CpeEngine.infer_cpe(service_name="ssh", product="OpenSSH", version="8.9p1")
    assert cpe_ssh is not None
    assert cpe_ssh.vendor == "openbsd"
    assert cpe_ssh.product == "openssh"
    assert cpe_ssh.version == "8.9p1"


def test_cpe_engine_infer_from_banner() -> None:
    banner = "Apache/2.4.49 (Debian) PHP/8.1.0"
    cpe = CpeEngine.infer_cpe(service_name="http", banner=banner)
    assert cpe is not None
    assert cpe.vendor == "apache"
    assert cpe.product == "http_server"
    assert cpe.version == "2.4.49"


# =============================================================================
# 3. CveDatabase Unit Tests
# =============================================================================


def test_cve_database_catalog_coverage() -> None:
    db = CveDatabase.get_instance()
    stats = db.get_stats()

    assert stats.total_cves >= 120
    assert stats.cisa_kev_count >= 50
    assert stats.high_epss_count >= 80
    assert stats.critical_severity_count >= 40
    assert stats.vendors_covered >= 20
    assert stats.products_covered >= 25


def test_cve_database_direct_get() -> None:
    db = CveDatabase.get_instance()
    cve = db.get_cve("CVE-2024-6387")
    assert cve is not None
    assert "regresshion" in cve.title.lower()
    assert cve.is_cisa_kev is True
    assert cve.epss_score > 0.90
    assert cve.fixed_version == "9.8p1"

    assert db.get_cve("CVE-NON-EXISTENT-9999") is None


def test_cve_database_search() -> None:
    db = CveDatabase.get_instance()

    # Search by keyword
    results = db.search(query="path traversal", min_cvss=9.0)
    assert len(results) > 0
    assert any("2021-41773" in r.cve_id for r in results)

    # Filter for CISA KEV
    kev_results = db.search(cisa_kev_only=True)
    assert all(r.is_cisa_kev for r in kev_results)

    # Filter by vendor
    nginx_results = db.search(vendor="nginx")
    assert len(nginx_results) > 0
    assert all(r.vendor == "nginx" for r in nginx_results)


def test_cve_database_evaluate_service_vulnerable() -> None:
    db = CveDatabase.get_instance()

    # OpenSSH 8.9p1 on port 22
    result = db.evaluate_service(
        target_endpoint="192.168.1.50",
        port=22,
        service_name="ssh",
        product="OpenSSH",
        version="8.9p1",
    )
    assert result.vendor == "openbsd"
    assert result.product == "openssh"
    assert result.version == "8.9p1"
    assert len(result.cves) >= 2
    assert any(c.cve_id == "CVE-2024-6387" for c in result.cves)
    assert result.cisa_kev_count >= 1
    assert result.weaponized is True
    assert len(result.findings) >= 2

    # Check generated finding attributes
    f0 = result.findings[0]
    assert f0.severity in (RiskSeverity.CRITICAL, RiskSeverity.HIGH)
    assert "Port 22" in f0.title
    assert f0.cvss_score is not None and f0.cvss_score >= 7.0


def test_cve_database_evaluate_service_patched() -> None:
    db = CveDatabase.get_instance()

    # OpenSSH 9.8p1 is fully patched against RegreSSHion & Terrapin
    result = db.evaluate_service(
        target_endpoint="192.168.1.50",
        port=22,
        service_name="ssh",
        product="OpenSSH",
        version="9.8p1",
    )
    assert not any(c.cve_id == "CVE-2024-6387" for c in result.cves)
    assert not any(c.cve_id == "CVE-2023-48795" for c in result.cves)


# =============================================================================
# 4. FeedSyncEngine Unit Tests
# =============================================================================


@pytest.mark.asyncio
async def test_feed_sync_offline_mode(tmp_path) -> None:
    sync_engine = FeedSyncEngine(cache_dir=tmp_path)
    db = CveDatabase.get_instance()

    stats = await sync_engine.sync_all(db=db, offline=True)
    assert stats.total_cves >= 120
    assert "Offline" in (stats.last_synced or "")


# =============================================================================
# 5. CLI Command Tests
# =============================================================================


def test_cli_cve_stats() -> None:
    res = runner.invoke(cve_app, ["stats"])
    assert res.exit_code == 0
    assert "Total Curated CVEs Tracked" in res.stdout
    assert "CISA KEV" in res.stdout


def test_cli_cve_search() -> None:
    res = runner.invoke(cve_app, ["search", "rapid reset"])
    assert res.exit_code == 0
    assert "CVE-2023-44487" in res.stdout


def test_cli_cve_search_json() -> None:
    res = runner.invoke(cve_app, ["search", "CVE-2024-6387", "--json"])
    assert res.exit_code == 0
    data = json.loads(res.stdout)
    assert len(data) >= 1
    assert data[0]["cve_id"] == "CVE-2024-6387"


def test_cli_cve_lookup_product_version() -> None:
    res = runner.invoke(cve_app, ["lookup", "--product", "nginx", "--version", "1.20.0"])
    assert res.exit_code == 0
    assert "Service Telemetry Evaluation" in res.stdout
    assert "CVE-2021-23017" in res.stdout


def test_cli_cve_lookup_banner() -> None:
    res = runner.invoke(cve_app, ["lookup", "--banner", "Apache/2.4.49"])
    assert res.exit_code == 0
    assert "CVE-2021-41773" in res.stdout


# =============================================================================
# 6. Dashboard REST API Tests
# =============================================================================


def test_dashboard_cve_api(tmp_path) -> None:
    app = create_app(storage_dir=tmp_path)
    client = TestClient(app)

    # 1. Stats endpoint
    resp = client.get("/api/cve/stats")
    assert resp.status_code == 200
    data = resp.json()
    assert data["total_cves"] >= 120
    assert data["cisa_kev_count"] >= 50

    # 2. Search endpoint
    resp = client.get("/api/cve/search?q=tomcat&min_cvss=8.0")
    assert resp.status_code == 200
    search_data = resp.json()
    assert search_data["count"] > 0
    assert any("tomcat" in r["product"].lower() for r in search_data["results"])

    # 3. Lookup endpoint
    resp = client.post(
        "/api/cve/lookup",
        json={"product": "php", "version": "8.3.7", "target": "10.0.0.5", "port": 80},
    )
    assert resp.status_code == 200
    lookup_data = resp.json()
    assert any(c["cve_id"] == "CVE-2024-4577" for c in lookup_data["cves"])
    assert len(lookup_data["findings"]) > 0

    # 4. Detail endpoint
    resp = client.get("/api/cve/CVE-2024-6387")
    assert resp.status_code == 200
    assert resp.json()["cve_id"] == "CVE-2024-6387"

    # 404 test
    resp_404 = client.get("/api/cve/CVE-9999-9999")
    assert resp_404.status_code == 404
