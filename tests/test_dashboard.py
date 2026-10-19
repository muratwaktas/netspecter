"""
Unit and integration tests for NetSpecter Web Dashboard & SOC Control Center
(netspecter.dashboard).
Tests data models, storage, scan manager, REST API endpoints, export handlers,
and Typer CLI integration.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from netspecter.cli.main import app as cli_app
from netspecter.core.models import (
    HostFinding,
    NetSpecterReport,
    RiskSeverity,
    WebFinding,
)
from netspecter.dashboard.app import create_dashboard_app
from netspecter.dashboard.manager import ScanManager
from netspecter.dashboard.models import (
    AttackSurfaceTopology,
    GraphEdge,
    GraphNode,
    LogMessage,
    ScanProfile,
    ScanRequest,
    ScanStatus,
    SystemHealth,
)
from netspecter.dashboard.storage import ScanStorage

runner = CliRunner()


# ==============================================================================
# Model Tests
# ==============================================================================


def test_dashboard_models_instantiation():
    """Verify all dashboard Pydantic models initialize and validate correctly."""
    req = ScanRequest(
        target="https://example.com",
        profile=ScanProfile.FULL,
        ports="80,443",
        concurrency=5,
        template_tags=["cve", "rce"],
        include_secrets=True,
        include_surface=True,
    )
    assert req.target == "https://example.com"
    assert req.profile == ScanProfile.FULL

    node = GraphNode(id="target-1", label="example.com", type="target")
    edge = GraphEdge(source="target-1", target="ip-1", label="resolves")
    topo = AttackSurfaceTopology(nodes=[node], edges=[edge])
    assert len(topo.nodes) == 1
    assert len(topo.edges) == 1

    log = LogMessage(
        timestamp=datetime.now(UTC),
        level="info",
        message="Discovery phase started",
    )
    assert log.level == "info"

    health = SystemHealth(
        uptime_seconds=120.0,
        active_scans=1,
        total_scans_recorded=4,
        engine_status="OK",
    )
    assert health.engine_status == "OK"


# ==============================================================================
# Storage Tests
# ==============================================================================


@pytest.mark.asyncio
async def test_scan_storage_lifecycle(tmp_path: Path):
    """Test storage persistence, state updates, logs, and topology generation."""
    storage = ScanStorage(storage_dir=tmp_path)
    scan_id = "test-scan-123"

    # 1. Create scan
    req = ScanRequest(target="https://target.corp.local", profile=ScanProfile.FULL)
    record = await storage.create_scan(scan_id, req)
    assert record is not None
    assert record.summary.target == "https://target.corp.local"
    assert record.summary.status == ScanStatus.PENDING

    # 2. Append logs
    log1 = LogMessage(level="INFO", message="Testing target connectivity")
    log2 = LogMessage(level="WARNING", message="Slow latency observed")
    await storage.append_log(scan_id, log1)
    await storage.append_log(scan_id, log2)
    assert len(record.logs) == 3  # initial log + 2

    # 3. Update progress
    await storage.update_progress(scan_id, 45, "Active Web Crawl")
    assert record.summary.progress_percent == 45
    assert record.summary.current_phase == "Active Web Crawl"

    # 4. Add findings via report
    report = NetSpecterReport(target="https://target.corp.local")
    finding1 = WebFinding(
        id="VULN-001",
        title="Apache Log4j RCE",
        severity=RiskSeverity.CRITICAL,
        category="Remote Code Execution",
        cwe_id="CWE-502",
        endpoint="https://target.corp.local:8080",
    )
    finding2 = WebFinding(
        id="VULN-002",
        title="Exposed AWS Secret Key",
        severity=RiskSeverity.HIGH,
        category="Leaked Secrets",
        endpoint="https://target.corp.local/config.json",
    )
    report.all_findings = [finding1, finding2]
    host1 = HostFinding(ip="192.168.1.50", is_up=True)
    report.hosts = [host1]

    # 5. Complete scan
    await storage.complete_scan(scan_id, report, duration_seconds=5.2)
    assert record.summary.status == ScanStatus.COMPLETED
    assert record.summary.progress_percent == 100
    assert record.summary.critical_count == 1
    assert record.summary.high_count == 1
    assert record.summary.risk_score > 0.0

    # 6. Verify topology generated
    assert record.topology is not None
    assert len(record.topology.nodes) >= 3
    assert any(n.type == "domain" for n in record.topology.nodes)
    assert any(n.type == "ip" for n in record.topology.nodes)
    assert any(n.type == "vuln" for n in record.topology.nodes)


# ==============================================================================
# Manager Tests
# ==============================================================================


@pytest.mark.asyncio
async def test_scan_manager_broadcast():
    """Test scan manager pub/sub broadcasting to subscribers."""
    manager = ScanManager()
    scan_id = "test-broadcast-123"

    received_messages: list[dict[str, Any]] = []

    class MockWebSocket:
        async def send_json(self, data: dict[str, Any]) -> None:
            received_messages.append(data)

    mock_ws = MockWebSocket()
    await manager.register_listener(mock_ws, scan_id=scan_id)  # type: ignore

    # Broadcast event
    await manager.broadcast_event(scan_id, "test_event", {"message": "hello socket"})
    assert len(received_messages) == 1
    assert received_messages[0]["event"] == "test_event"
    assert received_messages[0]["data"]["message"] == "hello socket"

    # Unregister
    await manager.unregister_listener(mock_ws, scan_id=scan_id)  # type: ignore


# ==============================================================================
# FastAPI REST & Static Endpoints Tests
# ==============================================================================


@pytest.fixture
def test_client(tmp_path: Path):
    """Create FastAPI test client with isolated storage directory."""
    from netspecter.dashboard.storage import scan_storage

    scan_storage.clear()
    app = create_dashboard_app(storage_dir=tmp_path)
    return TestClient(app)


def test_index_and_static_assets(test_client: TestClient):
    """Verify SPA index.html, CSS, and JS serve properly with 200 OK."""
    # 1. Index route
    resp = test_client.get("/")
    assert resp.status_code == 200
    assert "NetSpecter" in resp.text
    assert "<!DOCTYPE html>" in resp.text

    # 2. CSS route
    resp_css = test_client.get("/static/dashboard.css")
    assert resp_css.status_code == 200
    assert "cyber-theme" in resp_css.text

    # 3. JS route
    resp_js = test_client.get("/static/dashboard.js")
    assert resp_js.status_code == 200
    assert "NetSpecter Cyber Security Operations Center" in resp_js.text


def test_system_health_endpoint(test_client: TestClient):
    """Verify /api/system/health returns system operational metrics."""
    resp = test_client.get("/api/system/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["engine_status"] == "OK"
    assert "uptime_seconds" in data
    assert "active_scans" in data
    assert "total_scans_recorded" in data


def test_templates_catalog_endpoint(test_client: TestClient):
    """Verify /api/templates returns the built-in YAML security rules."""
    resp = test_client.get("/api/templates")
    assert resp.status_code == 200
    data = resp.json()
    assert "templates" in data
    assert len(data["templates"]) >= 10
    # Check that Log4j or Spring4Shell is listed
    template_ids = [t["id"] for t in data["templates"]]
    assert any("log4j" in tid.lower() or "spring" in tid.lower() for tid in template_ids)


def test_scan_crud_and_lifecycle(test_client: TestClient):
    """Verify starting, inspecting, cancelling, and listing scans via REST."""
    # 1. Initially no scans
    resp = test_client.get("/api/scans")
    assert resp.status_code == 200
    assert resp.json()["scans"] == []

    # 2. Launch a scan
    payload = {
        "target": "https://dashboard-test.local",
        "profile": "port_only",
        "ports": "80,443,8080",
        "concurrency": 2,
        "include_secrets": False,
        "include_surface": True,
    }
    resp_start = test_client.post("/api/scans/start", json=payload)
    assert resp_start.status_code == 200
    start_data = resp_start.json()
    assert "scan_id" in start_data
    assert start_data["status"] == "RUNNING"
    scan_id = start_data["scan_id"]

    # 3. Check listing contains new scan
    resp_list = test_client.get("/api/scans")
    assert resp_list.status_code == 200
    scans = resp_list.json()["scans"]
    assert len(scans) == 1
    assert scans[0]["scan_id"] == scan_id

    # 4. Get scan detail
    resp_detail = test_client.get(f"/api/scans/{scan_id}")
    assert resp_detail.status_code == 200
    detail = resp_detail.json()
    assert detail["target"] == "https://dashboard-test.local"

    # 5. Get topology
    resp_topo = test_client.get(f"/api/scans/{scan_id}/topology")
    assert resp_topo.status_code == 200
    topo = resp_topo.json()
    assert "nodes" in topo
    assert "edges" in topo

    # 6. Cancel scan
    resp_cancel = test_client.post(f"/api/scans/{scan_id}/cancel")
    assert resp_cancel.status_code == 200
    assert resp_cancel.json()["status"] == "CANCELLED"

    # 7. 404 on nonexistent scan
    resp_404 = test_client.get("/api/scans/nonexistent-id-999")
    assert resp_404.status_code == 404


def test_scan_export_formats(test_client: TestClient):
    """Verify exporting completed scans to HTML, JSON, and SARIF."""
    # Launch scan
    payload = {
        "target": "https://export-test.local",
        "profile": "templates_cve",
    }
    resp_start = test_client.post("/api/scans/start", json=payload)
    scan_id = resp_start.json()["scan_id"]

    # Ensure scan has completed report_data for export testing
    from netspecter.dashboard.storage import scan_storage

    report = NetSpecterReport(target="https://export-test.local")
    asyncio.run(scan_storage.complete_scan(scan_id, report, duration_seconds=1.5))

    # Test HTML export
    resp_html = test_client.get(f"/api/scans/{scan_id}/export/html")
    assert resp_html.status_code == 200
    assert "text/html" in resp_html.headers["content-type"]

    # Test JSON export
    resp_json = test_client.get(f"/api/scans/{scan_id}/export/json")
    assert resp_json.status_code == 200
    assert "application/json" in resp_json.headers["content-type"]
    exported_data = resp_json.json()
    assert "target" in exported_data

    # Test SARIF export
    resp_sarif = test_client.get(f"/api/scans/{scan_id}/export/sarif")
    assert resp_sarif.status_code == 200
    assert "sarif" in resp_sarif.headers["content-type"]


# ==============================================================================
# CLI Command Tests
# ==============================================================================


def test_cli_dashboard_help():
    """Verify `netspecter dashboard --help` and `netspecter ui --help`."""
    res1 = runner.invoke(cli_app, ["dashboard", "--help"])
    assert res1.exit_code == 0
    assert "Cyber Operations Center" in res1.output or "Web SOC Dashboard" in res1.output
    assert "--host" in res1.output
    assert "--port" in res1.output

    res2 = runner.invoke(cli_app, ["ui", "--help"])
    assert res2.exit_code == 0
    assert "--host" in res2.output
