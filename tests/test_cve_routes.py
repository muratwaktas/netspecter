"""
Unit tests for NetSpecter Threat Intelligence & CVE REST API Routes.
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from netspecter.dashboard.app import create_app
from netspecter.dashboard.storage import scan_storage


@pytest.fixture
def test_client(tmp_path):
    scan_storage.clear()
    app = create_app(storage_dir=tmp_path)
    return TestClient(app)


def test_cve_stats_endpoint(test_client: TestClient):
    """Verify /api/cve/stats returns aggregate catalog telemetry."""
    res = test_client.get("/api/cve/stats")
    assert res.status_code == 200
    data = res.json()
    assert "total_cves" in data
    assert "cisa_kev_count" in data
    assert "high_epss_count" in data
    assert "critical_severity_count" in data
    assert data["total_cves"] > 0
    assert data["cisa_kev_count"] > 0


def test_cve_search_endpoint(test_client: TestClient):
    """Verify /api/cve/search queries catalog with filters."""
    # 1. Search all
    res = test_client.get("/api/cve/search")
    assert res.status_code == 200
    data = res.json()
    assert data["count"] > 0
    assert len(data["results"]) > 0

    # 2. Filter by keyword
    res_ssh = test_client.get("/api/cve/search?q=openssh")
    assert res_ssh.status_code == 200
    ssh_data = res_ssh.json()
    assert any("CVE-2024-6387" in r["cve_id"] for r in ssh_data["results"])

    # 3. Filter by CISA KEV only
    res_kev = test_client.get("/api/cve/search?cisa_kev=true")
    assert res_kev.status_code == 200
    kev_data = res_kev.json()
    assert all(r["is_cisa_kev"] is True for r in kev_data["results"])


def test_cve_detail_endpoint(test_client: TestClient):
    """Verify /api/cve/{cve_id} returns exact CVE record or 404."""
    # Valid CVE
    res = test_client.get("/api/cve/CVE-2024-6387")
    assert res.status_code == 200
    record = res.json()
    assert record["cve_id"] == "CVE-2024-6387"
    assert record["is_cisa_kev"] is True
    assert record["cvss_score"] >= 8.0

    # Non-existent CVE
    res_404 = test_client.get("/api/cve/CVE-9999-99999")
    assert res_404.status_code == 404


def test_cve_lookup_service_endpoint(test_client: TestClient):
    """Verify /api/cve/lookup matches vulnerable service banners."""
    # 1. OpenSSH 8.9p1 -> Vulnerable to RegreSSHion
    payload = {
        "product": "OpenSSH",
        "version": "8.9p1",
        "service": "ssh",
        "target": "10.0.0.10",
        "port": 22,
    }
    res = test_client.post("/api/cve/lookup", json=payload)
    assert res.status_code == 200
    data = res.json()
    assert any(c["cve_id"] == "CVE-2024-6387" for c in data["cves"])
    assert data["weaponized"] is True

    # 2. OpenSSH 9.8p1 -> Fully Patched
    payload_patched = {
        "product": "OpenSSH",
        "version": "9.8p1",
        "service": "ssh",
        "target": "10.0.0.10",
        "port": 22,
    }
    res_p = test_client.post("/api/cve/lookup", json=payload_patched)
    assert res_p.status_code == 200
    data_p = res_p.json()
    assert not any(c["cve_id"] == "CVE-2024-6387" for c in data_p["cves"])


def test_cve_sync_endpoint(test_client: TestClient):
    """Verify /api/cve/sync triggers catalog update in offline mode."""
    res = test_client.post("/api/cve/sync", json={"offline": True})
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "success"
    assert data["total_cves"] > 0
