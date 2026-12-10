"""
Unit tests for Attack Graph & Simulation REST API Routes.
"""

from __future__ import annotations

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
def test_client(tmp_path):
    scan_storage.clear()
    app = create_app(storage_dir=tmp_path)
    return TestClient(app)


@pytest.mark.asyncio
async def test_attack_graph_and_simulation_api(test_client, tmp_path):
    # Seed a completed scan with a weaponized CVE and chained finding
    rep = NetSpecterReport(
        target="corp-target.internal",
        scan_type="autonomous",
    )
    rep.hosts = [
        HostFinding(
            ip="10.0.0.10",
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
            id="f-ssh-rce",
            title="OpenSSH RegreSSHion RCE Vulnerability (CVE-2024-6387)",
            severity=RiskSeverity.CRITICAL,
            endpoint="10.0.0.10:22",
            cve_id="CVE-2024-6387",
            is_cisa_kev=True,
            epss_score=0.958,
            cvss_score=9.8,
        ),
        WebFinding(
            id="f-env-leak",
            title="Exposed .env Configuration Leaking AWS Secrets",
            severity=RiskSeverity.HIGH,
            endpoint="http://corp-target.internal/.env",
            cwe_id="CWE-200",
        ),
    ]
    from netspecter.intel.models import RansomwareCampaign, ThreatIntelCorrelation

    rep.threat_intel_correlation = ThreatIntelCorrelation(
        target="corp-target.internal",
        total_associated_threat_actors=1,
        matched_ransomware_groups=[
            RansomwareCampaign(
                actor_id="ACTOR-LOCKBIT-3",
                actor_name="LockBit 3.0",
                origin_region="Eastern Europe",
                weaponized_cves=["CVE-2024-6387"],
                summary="LockBit syndicate",
            )
        ],
        actively_targeted_cves=["CVE-2024-6387"],
        cisa_kev_active_cves=["CVE-2024-6387"],
        ransomware_exposure_score=9.5,
        urgency_recommendation="Urgent emergency patching",
    )
    rep.calculate_summary()

    scan_id = "test-sim-scan-001"
    scan_detail = ScanDetail(
        summary=ScanSummaryItem(
            id=scan_id,
            target="corp-target.internal",
            profile=ScanProfile.FULL,
            status=ScanStatus.COMPLETED,
            created_at=rep.started_at,
        ),
        request=ScanRequest(target="corp-target.internal", profile=ScanProfile.FULL),
        report_data=rep.model_dump(mode="json"),
    )
    await scan_storage.save_scan(scan_detail)

    # 1. Test /api/attack/graph/{scan_id}
    res_graph = test_client.get(f"/api/attack/graph/{scan_id}")
    assert res_graph.status_code == 200
    graph_data = res_graph.json()
    assert graph_data["scan_id"] == scan_id
    assert graph_data["total_nodes"] > 0
    assert len(graph_data["elements"]) > 0
    assert any(
        el["data"].get("cve_id") == "CVE-2024-6387"
        for el in graph_data["elements"]
        if el["group"] == "nodes"
    )
    assert any(
        "LockBit 3.0" in el["data"].get("ransomware_cartels", [])
        for el in graph_data["elements"]
        if el["group"] == "nodes"
    )

    # 2. Test /api/attack/simulation/{scan_id}
    res_sim = test_client.get(f"/api/attack/simulation/{scan_id}")
    assert res_sim.status_code == 200
    sim_data = res_sim.json()
    assert "viable_paths_count" in sim_data
    assert "top_choke_points" in sim_data
    assert "remediation_summary" in sim_data
    assert sim_data["available_patches_count"] >= 1
    assert "remediate_cve_2024_6387_regresshion.sh" in [p["file_name"] for p in sim_data["patches"]]

    # 3. Test /api/attack/simulation/{scan_id}/what-if
    res_whatif = test_client.post(
        f"/api/attack/simulation/{scan_id}/what-if",
        json={"cve_id": "CVE-2024-6387"},
    )
    assert res_whatif.status_code == 200
    whatif_data = res_whatif.json()
    assert whatif_data["patched_target"] == "CVE-2024-6387"
    assert "risk_reduction_percentage" in whatif_data
    assert "paths_severed" in whatif_data

    # 4. Test /api/attack/remediations/{scan_id}
    res_rem = test_client.get(f"/api/attack/remediations/{scan_id}")
    assert res_rem.status_code == 200
    rem_data = res_rem.json()
    assert rem_data["total_patches"] >= 1
    assert (
        "site_remediation.yml" in rem_data.get("ansible_playbook", "")
        or "ansible_playbook" in rem_data
    )
