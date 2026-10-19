"""
Unit tests for NetSpecter Dashboard Autonomous Remediation REST API Routes.
Tests /api/remediation/bundle/{scan_id}, /api/remediation/generate,
/api/remediation/patch/{scan_id}/{patch_id}, and /api/remediation/export.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from netspecter.core.models import (
    HostFinding,
    NetSpecterReport,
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
def test_client(tmp_path: Path) -> TestClient:
    scan_storage.clear()
    app = create_app(storage_dir=tmp_path)
    return TestClient(app)


def _seed_sample_scan(scan_id: str, target: str = "remed-api.corp") -> ScanDetail:
    rep = NetSpecterReport(target=target, scan_type="comprehensive")
    rep.hosts = [
        HostFinding(
            ip="10.0.5.20",
            is_up=True,
            ports=[
                PortFinding(
                    port=22,
                    status=PortStatus.OPEN,
                    service=ServiceInfo(name="ssh", product="OpenSSH", version="8.9p1"),
                )
            ],
        )
    ]
    rep.all_findings = [
        WebFinding(
            id="find-ssh-rce",
            title="OpenSSH RegreSSHion Remote Code Execution (CVE-2024-6387)",
            severity=RiskSeverity.CRITICAL,
            endpoint="10.0.5.20:22",
            cve_id="CVE-2024-6387",
            is_cisa_kev=True,
        ),
        WebFinding(
            id="find-terrapin",
            title="SSH Terrapin Attack Protocol Downgrade (CVE-2023-48795)",
            severity=RiskSeverity.MEDIUM,
            endpoint="10.0.5.20:22",
            cve_id="CVE-2023-48795",
        ),
    ]
    rep.calculate_summary()

    detail = ScanDetail(
        summary=ScanSummaryItem(
            id=scan_id,
            target=target,
            profile=ScanProfile.FULL,
            status=ScanStatus.COMPLETED,
            created_at=rep.started_at,
        ),
        request=ScanRequest(target=target, profile=ScanProfile.FULL),
        report_data=rep.model_dump(mode="json"),
    )
    return detail


@pytest.mark.asyncio
async def test_get_remediation_bundle_not_found(test_client: TestClient):
    resp = test_client.get("/api/remediation/bundle/non-existent-scan")
    assert resp.status_code == 404
    assert "not found" in resp.json()["detail"].lower()


@pytest.mark.asyncio
async def test_get_remediation_bundle_success(test_client: TestClient):
    scan_id = "scan-rem-001"
    detail = _seed_sample_scan(scan_id, target="remed-api.corp")
    await scan_storage.save_scan(detail)

    resp = test_client.get(f"/api/remediation/bundle/{scan_id}")
    assert resp.status_code == 200
    data = resp.json()
    assert data["target"] == "remed-api.corp"
    assert data["total_patches"] >= 2
    assert any(p["cve_id"] == "CVE-2024-6387" for p in data["patches"])
    assert data["ansible_playbook"] is not None
    assert "Mitigate OpenSSH RegreSSHion" in data["ansible_playbook"]


@pytest.mark.asyncio
async def test_generate_custom_remediation_endpoint(test_client: TestClient):
    payload = {
        "target": "adhoc.corp",
        "cves": ["CVE-2024-6387", "CVE-2018-1000115"],
        "include_playbook": False,
    }
    resp = test_client.post("/api/remediation/generate", json=payload)
    assert resp.status_code == 200
    data = resp.json()
    assert data["target"] == "adhoc.corp"
    assert data["total_patches"] >= 2
    assert data["ansible_playbook"] is None


@pytest.mark.asyncio
async def test_get_specific_patch_endpoint(test_client: TestClient):
    scan_id = "scan-rem-002"
    detail = _seed_sample_scan(scan_id, target="patch-test.corp")
    await scan_storage.save_scan(detail)

    # 1. Fetch bundle to get a patch ID
    bundle_resp = test_client.get(f"/api/remediation/bundle/{scan_id}")
    assert bundle_resp.status_code == 200
    patches = bundle_resp.json()["patches"]
    patch_id = patches[0]["patch_id"]

    # 2. Fetch specific patch
    patch_resp = test_client.get(f"/api/remediation/patch/{scan_id}/{patch_id}")
    assert patch_resp.status_code == 200
    patch_data = patch_resp.json()
    assert patch_data["patch_id"] == patch_id
    assert "file_name" in patch_data
    assert "content" in patch_data

    # 3. Non-existent patch
    err_resp = test_client.get(f"/api/remediation/patch/{scan_id}/invalid-patch-id")
    assert err_resp.status_code == 404


@pytest.mark.asyncio
async def test_export_remediation_bundle_endpoint(test_client: TestClient, tmp_path: Path):
    scan_id = "scan-rem-003"
    detail = _seed_sample_scan(scan_id, target="export-test.corp")
    await scan_storage.save_scan(detail)

    out_dir = tmp_path / "exported_patches"
    payload = {
        "scan_id": scan_id,
        "output_dir": str(out_dir),
    }

    resp = test_client.post("/api/remediation/export", json=payload)
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "success"
    assert data["total_patches"] >= 2

    assert out_dir.is_dir()
    assert (out_dir / "site_remediation.yml").exists()
    assert (out_dir / "remediation_manifest.json").exists()
    assert any(f.endswith(".sh") for f in data["written_files"])
