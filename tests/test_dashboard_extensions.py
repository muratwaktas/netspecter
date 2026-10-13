"""
Integration tests for NetSpecter Dashboard Proxy & Active Directory endpoints.
Verifies proxy lifecycle, repeater execution, AD overview metrics, pathfinding, and BloodHound export.
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from netspecter.dashboard.app import create_dashboard_app


@pytest.fixture
def client():
    app = create_dashboard_app()
    return TestClient(app)


def test_proxy_status_and_intercept_toggle(client: TestClient):
    """Verify /api/proxy/status and /api/proxy/intercept/toggle endpoints."""
    res = client.get("/api/proxy/status")
    assert res.status_code == 200
    data = res.json()
    assert "is_running" in data
    assert "intercept_enabled" in data
    assert "stats" in data

    # Toggle intercept ON
    res_toggle = client.post("/api/proxy/intercept/toggle", json={"enabled": True})
    assert res_toggle.status_code == 200
    assert res_toggle.json()["intercept_enabled"] is True

    # Toggle intercept OFF
    res_toggle_off = client.post("/api/proxy/intercept/toggle", json={"enabled": False})
    assert res_toggle_off.status_code == 200
    assert res_toggle_off.json()["intercept_enabled"] is False


def test_proxy_flows_list_and_clear(client: TestClient):
    """Verify /api/proxy/flows query and clear endpoints."""
    res = client.get("/api/proxy/flows")
    assert res.status_code == 200
    data = res.json()
    assert "total" in data
    assert "flows" in data

    # Clear flows
    res_del = client.delete("/api/proxy/flows")
    assert res_del.status_code == 200
    assert res_del.json()["status"] == "CLEARED"


def test_repeater_workbench_execution(client: TestClient):
    """Verify Burp Suite-style Repeater executor endpoint."""
    res = client.post(
        "/api/proxy/repeater/send",
        json={
            "method": "GET",
            "url": "https://httpbin.org/get",
            "headers": {"User-Agent": "NetSpecter-Test"},
        },
    )
    # Even if external network is unavailable or times out, endpoint responds cleanly with 200 or 502
    assert res.status_code in (200, 502)
    if res.status_code == 200:
        data = res.json()
        assert "status_code" in data
        assert "elapsed_ms" in data
        assert "body" in data

    # History endpoint
    hist_res = client.get("/api/proxy/repeater/history")
    assert hist_res.status_code == 200
    assert "history" in hist_res.json()


def test_active_directory_overview_and_topology(client: TestClient):
    """Verify /api/ad/overview and /api/ad/topology endpoints."""
    res = client.get("/api/ad/overview")
    assert res.status_code == 200
    data = res.json()
    assert data["domain_name"] == "NORTHWIND.CORP"
    assert data["total_users"] >= 5
    assert len(data["attack_paths"]) > 0
    assert len(data["choke_points"]) > 0

    # Topology
    topo_res = client.get("/api/ad/topology")
    assert topo_res.status_code == 200
    topo = topo_res.json()
    assert len(topo["nodes"]) >= 5
    assert len(topo["edges"]) >= 5
    assert len(topo["high_value_targets"]) >= 1


def test_active_directory_pathfinding(client: TestClient):
    """Verify /api/ad/paths computes shortest attack path between domain principals."""
    topo = client.get("/api/ad/topology").json()
    nodes = {n["label"]: n["id"] for n in topo["nodes"]}

    intern_sid = nodes.get("ali.intern")
    da_sid = nodes.get("Domain Admins")
    assert intern_sid is not None
    assert da_sid is not None

    res = client.post(
        "/api/ad/paths",
        json={"source_sid": intern_sid, "target_sid": da_sid},
    )
    assert res.status_code == 200
    data = res.json()
    path = data.get("shortest_path")
    assert path is not None
    assert path["hop_count"] > 0
    assert path["source_name"] == "ali.intern"
    assert path["target_name"] == "Domain Admins"
    assert len(path["steps"]) > 0


def test_active_directory_bloodhound_zip_export(client: TestClient):
    """Verify /api/ad/export/bloodhound returns a valid zip file."""
    res = client.get("/api/ad/export/bloodhound")
    assert res.status_code == 200
    assert res.headers["content-type"] == "application/zip"
    # Zip magic number PK\x03\x04
    assert res.content[:4] == b"PK\x03\x04"
