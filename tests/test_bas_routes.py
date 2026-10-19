"""
Unit and integration tests for NetSpecter BAS REST API Endpoints (/api/bas/*).
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from netspecter.core.models import (
    HostFinding,
    PortFinding,
    PortStatus,
    RiskSeverity,
    ServiceInfo,
    WebFinding,
)
from netspecter.dashboard.app import create_app
from netspecter.dashboard.models import (
    ScanDetail,
    ScanProfile,
    ScanRequest,
    ScanStatus,
    ScanSummaryItem,
)
from netspecter.dashboard.storage import scan_storage


@pytest.fixture
def test_client(tmp_path):
    scan_storage.clear()
    app = create_app(storage_dir=tmp_path)
    return TestClient(app)


def test_get_mitre_matrix_endpoint(test_client):
    """Test retrieving the 14-tactic MITRE ATT&CK Matrix."""
    resp = test_client.get("/api/bas/matrix")
    assert resp.status_code == 200
    data = resp.json()
    assert data["total_tactics"] == 14
    assert len(data["tactics"]) == 14
    assert data["total_techniques"] >= 20


def test_get_adversary_profiles_endpoint(test_client):
    """Test listing adversary profiles and single profile detail."""
    resp = test_client.get("/api/bas/profiles")
    assert resp.status_code == 200
    data = resp.json()
    assert data["total"] >= 6
    assert any(p["actor_id"] == "apt29" for p in data["profiles"])

    # Detail endpoint
    detail_resp = test_client.get("/api/bas/profiles/apt29")
    assert detail_resp.status_code == 200
    detail = detail_resp.json()
    assert detail["name"] == "APT29 (Cozy Bear / Nobelium)"
    assert len(detail["playbook_techniques"]) >= 10

    # 404 for invalid profile
    bad_resp = test_client.get("/api/bas/profiles/unknown_actor")
    assert bad_resp.status_code == 404


def test_get_technique_details_endpoint(test_client):
    """Test querying a single technique by ID."""
    resp = test_client.get("/api/bas/technique/T1059.001")
    assert resp.status_code == 200
    data = resp.json()
    assert data["technique_id"] == "T1059.001"
    assert "PowerShell" in data["name"]
    assert len(data["atomic_tests"]) > 0
    assert len(data["sigma_rules"]) > 0

    bad_resp = test_client.get("/api/bas/technique/INVALID_TID")
    assert bad_resp.status_code == 404


@pytest.mark.asyncio
async def test_bas_simulate_and_campaign_endpoints(test_client, tmp_path):
    """Test launching an emulation simulation, listing campaigns, and downloading artifacts."""
    # 1. Seed a scan with findings
    from datetime import UTC, datetime

    now = datetime.now(UTC)

    detail = ScanDetail(
        scan_id="scan-bas-test",
        target="10.20.30.40",
        status=ScanStatus.COMPLETED,
        summary=ScanSummaryItem(
            id="scan-bas-test",
            target="10.20.30.40",
            profile=ScanProfile.FULL,
            status=ScanStatus.COMPLETED,
            created_at=now,
            total_findings=2,
            critical_count=1,
        ),
        request=ScanRequest(target="10.20.30.40", profile=ScanProfile.FULL),
        findings=[
            WebFinding(
                id="f-web-rce",
                title="Remote Code Execution via Spring4Shell",
                url="http://10.20.30.40/app",
                severity=RiskSeverity.CRITICAL,
                description="Exploitation of ClassLoader manipulation to drop web shell.",
            )
        ],
        hosts=[
            HostFinding(
                ip="10.20.30.40",
                is_up=True,
                ports=[
                    PortFinding(
                        port=8080,
                        status=PortStatus.OPEN,
                        service=ServiceInfo(name="http", product="Apache Tomcat", version="9.0.50"),
                    )
                ],
            )
        ],
    )
    await scan_storage.save_scan(detail)

    # 2. Trigger BAS simulation correlating scan_id
    sim_resp = test_client.post(
        "/api/bas/simulate",
        json={
            "target": "10.20.30.40",
            "profile_id": "apt29",
            "dry_run": True,
            "scan_id": "scan-bas-test",
        },
    )
    assert sim_resp.status_code == 200
    report = sim_resp.json()
    campaign_id = report["campaign_id"]
    assert campaign_id.startswith("bas-")
    assert report["total_techniques"] > 0
    assert 0.0 <= report["detection_posture_score"] <= 100.0

    # 3. Retrieve campaign details
    camp_resp = test_client.get(f"/api/bas/campaign/{campaign_id}")
    assert camp_resp.status_code == 200
    camp_data = camp_resp.json()
    assert camp_data["campaign_id"] == campaign_id

    # 4. List campaigns
    list_resp = test_client.get("/api/bas/campaigns")
    assert list_resp.status_code == 200
    list_data = list_resp.json()
    assert list_data["total"] >= 1
    assert any(c["campaign_id"] == campaign_id for c in list_data["campaigns"])

    # 5. Export Sigma rules
    sigma_resp = test_client.get(f"/api/bas/campaign/{campaign_id}/sigma")
    assert sigma_resp.status_code == 200
    assert "application/x-yaml" in sigma_resp.headers.get("content-type", "")
    assert "NetSpecter BAS Generated Sigma Defense Pack" in sigma_resp.text

    # 6. Retrieve Compliance gap matrix
    comp_resp = test_client.get(f"/api/bas/campaign/{campaign_id}/compliance")
    assert comp_resp.status_code == 200
    comp_data = comp_resp.json()
    assert comp_data["campaign_id"] == campaign_id
    assert len(comp_data["summaries"]) > 0

    # 7. Matrix with overlaid campaign verdicts
    matrix_resp = test_client.get(f"/api/bas/matrix?campaign_id={campaign_id}")
    assert matrix_resp.status_code == 200
    matrix_data = matrix_resp.json()
    assert len(matrix_data["tactics"]) == 14

    # 8. Test simulation with scan_id="latest"
    latest_sim_resp = test_client.post(
        "/api/bas/simulate",
        json={
            "target": "",
            "profile_id": "fin7",
            "dry_run": True,
            "scan_id": "latest",
        },
    )
    assert latest_sim_resp.status_code == 200
    latest_report = latest_sim_resp.json()
    assert latest_report["target"] == "10.20.30.40"
    assert latest_report["total_techniques"] > 0
