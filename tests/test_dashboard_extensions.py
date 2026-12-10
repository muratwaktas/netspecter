"""
Integration tests for NetSpecter Dashboard Proxy & Active Directory endpoints.
Verifies proxy lifecycle, repeater execution, AD overview metrics, pathfinding, and BloodHound export.
"""

from __future__ import annotations

import asyncio

import pytest
from fastapi.testclient import TestClient

from netspecter.core.models import (
    HostFinding,
    NetSpecterReport,
    PortFinding,
    RiskSeverity,
    ServiceInfo,
    WebFinding,
)
from netspecter.dashboard.app import create_dashboard_app
from netspecter.dashboard.models import ScanProfile, ScanRequest
from netspecter.dashboard.storage import scan_storage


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


def test_attack_graph_dashboard_endpoint(client: TestClient):
    """Verify /api/scans/{scan_id}/attack-graph endpoint returns graph, simulation and mermaid."""
    scan_id = "test-dashboard-ag-123"
    report = NetSpecterReport(
        target="https://target.corp.local",
        hosts=[
            HostFinding(
                ip="192.168.1.10",
                ports=[
                    PortFinding(port=22, service=ServiceInfo(name="OpenSSH")),
                    PortFinding(port=80, service=ServiceInfo(name="nginx")),
                    PortFinding(port=445, service=ServiceInfo(name="microsoft-ds")),
                ],
            ),
        ],
        web_findings=[
            WebFinding(
                id="FIND-01",
                title="Remote Code Execution",
                severity=RiskSeverity.CRITICAL,
                description="RCE vulnerability",
                url="https://target.corp.local/upload",
            ),
        ],
    )

    req = ScanRequest(target="https://target.corp.local", profile=ScanProfile.FULL)
    asyncio.run(scan_storage.create_scan(scan_id, req))
    asyncio.run(scan_storage.complete_scan(scan_id, report, duration_seconds=2.0))

    try:
        res = client.get(f"/api/scans/{scan_id}/attack-graph")
        assert res.status_code == 200
        data = res.json()
        assert data["scan_id"] == scan_id
        assert data["target"] == "https://target.corp.local"
        assert "graph" in data
        assert "simulation" in data
        assert "mermaid" in data
        assert len(data["graph"]["nodes"]) > 0
        assert "graph LR" in data["mermaid"]
    finally:
        asyncio.run(scan_storage.delete_scan(scan_id))


def test_intruder_dashboard_endpoints(client: TestClient):
    """Verify /api/intruder/wordlists, /start, /jobs, /results, and /stop endpoints."""
    # 1. Wordlists catalog
    wl_res = client.get("/api/intruder/wordlists")
    assert wl_res.status_code == 200
    wls = wl_res.json().get("wordlists", [])
    assert len(wls) >= 4
    wl_ids = [w["id"] for w in wls]
    assert "sqli_auth_bypass" in wl_ids

    # 2. Start an intruder job
    start_payload = {
        "template_raw": 'POST /api/v1/auth HTTP/1.1\r\nHost: target.local\r\n\r\n{"user":"§admin§"}',
        "target_url": "https://target.corp.local/auth",
        "attack_mode": "sniper",
        "payloads": ["' OR 1=1--", "admin", "test"],
        "concurrency": 2,
    }
    start_res = client.post("/api/intruder/start", json=start_payload)
    assert start_res.status_code == 200
    job_data = start_res.json()
    assert "job_id" in job_data
    job_id = job_data["job_id"]

    # 3. Check jobs listing
    jobs_res = client.get("/api/intruder/jobs")
    assert jobs_res.status_code == 200
    assert any(j["job_id"] == job_id for j in jobs_res.json().get("jobs", []))

    # 4. Check job status
    status_res = client.get(f"/api/intruder/jobs/{job_id}")
    assert status_res.status_code == 200
    assert "summary" in status_res.json()

    # 5. Check job results
    results_res = client.get(f"/api/intruder/jobs/{job_id}/results")
    assert results_res.status_code == 200
    assert "results" in results_res.json()

    # 6. Stop job
    stop_res = client.post(f"/api/intruder/jobs/{job_id}/stop")
    assert stop_res.status_code == 200
    assert stop_res.json()["status"] == "cancelled"


def test_c2_lateral_dashboard_endpoints(client: TestClient):
    """Verify /api/c2/profiles, /beacon-test, /simulate, and /ttps endpoints."""
    # 1. Profiles list
    prof_res = client.get("/api/c2/profiles")
    assert prof_res.status_code == 200
    profs = prof_res.json().get("profiles", [])
    assert len(profs) >= 4
    prof_ids = [p["id"] for p in profs]
    assert "apt29_cozy_bear" in prof_ids
    assert "cobalt_strike_jquery" in prof_ids

    # 2. Beacon test check-in
    beacon_res = client.post(
        "/api/c2/beacon-test",
        json={"profile_name": "apt29_cozy_bear", "host_ip": "10.100.4.15"},
    )
    assert beacon_res.status_code == 200
    checkin = beacon_res.json().get("checkin", {})
    assert checkin["protocol"] == "HTTPS"
    assert "APT29" in checkin["adversary_group"]
    assert checkin["sleep_jitter_sec"] > 0
    assert "graph.microsoft.com" in checkin["user_agent"] or "headers" in checkin

    # 3. Lateral movement simulation
    sim_res = client.post(
        "/api/c2/simulate",
        json={
            "target_org": "Acme Corp",
            "profile_name": "apt29_cozy_bear",
            "entry_ip": "10.100.4.15",
            "target_objective": "Domain Controller (DC01)",
        },
    )
    assert sim_res.status_code == 200
    sim_data = sim_res.json()
    assert sim_data["target_organization"] == "Acme Corp"
    assert len(sim_data["active_beacons"]) >= 1
    assert len(sim_data["lateral_plans"]) >= 1
    assert len(sim_data["lateral_plans"][0]["hops"]) >= 3
    assert len(sim_data["edr_detection_matrix"]) > 0

    # 4. TTPs catalog
    ttps_res = client.get("/api/c2/ttps")
    assert ttps_res.status_code == 200
    techniques = ttps_res.json().get("techniques", [])
    assert len(techniques) >= 5
    t_names = [t["technique_name"] for t in techniques]
    assert any("Pass-the-Hash" in name for name in t_names)


def test_executive_report_export_endpoints(client: TestClient):
    """Verify /api/scans/{scan_id}/export/executive and executive-json endpoints."""
    scan_id = "test-dashboard-exec-123"
    report = NetSpecterReport(
        target="https://corp.internal",
        web_findings=[
            WebFinding(
                id="FIND-01",
                title="SQL Injection",
                severity=RiskSeverity.HIGH,
                description="SQLi vulnerability",
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            )
        ],
    )
    req = ScanRequest(target="https://corp.internal", profile=ScanProfile.FULL)
    asyncio.run(scan_storage.create_scan(scan_id, req))
    asyncio.run(scan_storage.complete_scan(scan_id, report, duration_seconds=1.0))

    try:
        # 1. HTML export
        res_html = client.get(f"/api/scans/{scan_id}/export/executive")
        assert res_html.status_code == 200
        assert "text/html" in res_html.headers["content-type"]
        assert "Executive Cybersecurity Assessment Report" in res_html.text

        # 2. JSON summary export
        res_json = client.get(f"/api/scans/{scan_id}/export/executive-json")
        assert res_json.status_code == 200
        data = res_json.json()
        assert "posture_score" in data
        assert "financial_risk_usd" in data
        assert "radar_dimensions" in data
    finally:
        asyncio.run(scan_storage.delete_scan(scan_id))


def test_payload_routes_endpoints(client: TestClient):
    """Verify /api/payloads/* generation, polyglots, and listener management endpoints."""
    # 1. Templates catalog
    tpl_res = client.get("/api/payloads/templates")
    assert tpl_res.status_code == 200
    tpl_data = tpl_res.json()
    assert "languages" in tpl_data
    assert any(lang["id"] == "bash" for lang in tpl_data["languages"])
    assert any(lang["id"] == "powershell" for lang in tpl_data["languages"])

    # 2. Polyglots catalog
    poly_res = client.get("/api/payloads/polyglots")
    assert poly_res.status_code == 200
    poly_data = poly_res.json()
    assert "polyglots" in poly_data
    assert len(poly_data["polyglots"]) >= 6

    # 3. Generate reverse shell
    gen_req = {
        "lhost": "10.10.14.99",
        "lport": 8888,
        "language": "python",
        "platform": "linux",
        "shell_type": "reverse_tcp",
        "encoding": "raw",
        "shell_binary": "/bin/bash",
    }
    gen_res = client.post("/api/payloads/generate", json=gen_req)
    assert gen_res.status_code == 200
    gen_data = gen_res.json()
    assert "10.10.14.99" in gen_data["raw_payload"]
    assert "8888" in gen_data["raw_payload"]
    assert "rlwrap nc -lvnp 8888" in gen_data["listener_command"]

    # 4. Listener lifecycle
    test_port = 24446
    start_res = client.post(
        "/api/payloads/listeners/start", json={"port": test_port, "host": "127.0.0.1"}
    )
    assert start_res.status_code == 200
    assert start_res.json()["success"] is True

    # List listeners
    list_res = client.get("/api/payloads/listeners")
    assert list_res.status_code == 200
    listeners = list_res.json()["listeners"]
    assert any(item["port"] == test_port for item in listeners)

    # Stop listener
    stop_res = client.post("/api/payloads/listeners/stop", json={"port": test_port})
    assert stop_res.status_code == 200
    assert stop_res.json()["success"] is True

    # 5. List sessions
    sess_res = client.get("/api/payloads/sessions")
    assert sess_res.status_code == 200
    assert "sessions" in sess_res.json()


def test_dashboard_spa_assets_contain_new_views_and_handlers(client: TestClient):
    """Verify SPA index.html and dashboard.js expose IoT, AI, and Threat Intel suites."""
    # 1. HTML View Panels & Sidebar
    res_html = client.get("/")
    assert res_html.status_code == 200
    html_text = res_html.text
    assert 'id="view-iot"' in html_text
    assert 'id="view-ai"' in html_text
    assert 'id="view-intel"' in html_text
    assert 'data-view="iot"' in html_text
    assert 'data-view="ai"' in html_text
    assert 'data-view="intel"' in html_text

    # 2. JavaScript Handlers & Initialization
    res_js = client.get("/static/dashboard.js")
    assert res_js.status_code == 200
    js_text = res_js.text
    assert "launchIotAudit" in js_text
    assert "launchAiAudit" in js_text
    assert "correlateRansomware" in js_text
    assert "exportIotDossier" in js_text
    assert "exportAiDossier" in js_text
    assert "exportIntelDossier" in js_text
    assert "checkSlopsquatPackage" in js_text
    assert "testSingleAiVector" in js_text
    assert "runTyposquatAudit" in js_text
    assert "runBreachSearch" in js_text


def test_ai_dashboard_endpoints(client: TestClient):
    """Verify /api/ai/vectors, /api/ai/verify-package, and /api/ai/audit endpoints."""
    # 1. Vectors Catalog
    vec_res = client.get("/api/ai/vectors")
    assert vec_res.status_code == 200
    vectors = vec_res.json()
    assert len(vectors) >= 5
    assert any("AI-" in v["id"] or "Injection" in v["name"] for v in vectors)

    # Filtered vector query
    filtered_res = client.get("/api/ai/vectors?vuln_type=prompt")
    assert filtered_res.status_code == 200
    assert len(filtered_res.json()) > 0

    # 2. Package Registry Verification (Real package vs Hallucinated)
    real_pkg_res = client.post(
        "/api/ai/verify-package",
        json={"package_name": "requests", "ecosystem": "pypi"},
    )
    assert real_pkg_res.status_code == 200
    assert real_pkg_res.json()["is_hallucinated"] is False

    fake_pkg_res = client.post(
        "/api/ai/verify-package",
        json={"package_name": "nonexistent-hallucinated-package-xyz-123456", "ecosystem": "pypi"},
    )
    assert fake_pkg_res.status_code == 200
    assert fake_pkg_res.json()["is_hallucinated"] is True


def test_threat_intel_dashboard_endpoints(client: TestClient):
    """Verify /api/intel/actors, /api/intel/correlate, /api/intel/typosquat, and /api/intel/breach."""
    # 1. Actors Catalog
    actors_res = client.get("/api/intel/actors")
    assert actors_res.status_code == 200
    actors = actors_res.json()
    assert len(actors) >= 4
    assert any("LockBit" in a["actor_name"] for a in actors)
    assert any("Akira" in a["actor_name"] for a in actors)

    # 2. Threat Correlation
    corr_res = client.post(
        "/api/intel/correlate",
        json={
            "target": "vpn.corp.net",
            "cve_ids": ["CVE-2024-6387", "CVE-2023-4966"],
        },
    )
    assert corr_res.status_code == 200
    corr_data = corr_res.json()
    assert corr_data["ransomware_exposure_score"] > 0
    assert len(corr_data["matched_ransomware_groups"]) > 0
    assert "CVE-2024-6387" in corr_data["actively_targeted_cves"]

    # 3. Typosquat Audit
    typo_res = client.post(
        "/api/intel/typosquat",
        json={"domain": "example.com", "max_candidates": 10},
    )
    assert typo_res.status_code == 200
    typo_data = typo_res.json()
    assert typo_data["target_domain"] == "example.com"
    assert typo_data["total_permutations_generated"] > 0

    # 4. Breach Search
    breach_res = client.post(
        "/api/intel/breach",
        json={"query": "admin@example.com"},
    )
    assert breach_res.status_code == 200
    breach_data = breach_res.json()
    assert "query" in breach_data
    assert "is_domain_query" in breach_data
    assert "breaches" in breach_data


def test_iot_dashboard_scan_validation(client: TestClient):
    """Verify /api/iot/* endpoints and validation."""
    # Empty target should return 422 or 400
    bad_res = client.post("/api/iot/scan", json={"target": "", "timeout": 2.0})
    assert bad_res.status_code in (400, 422)


def test_iot_dashboard_all_endpoints(client: TestClient):
    """Verify all /api/iot/* endpoints handle requests and return IotSecurityReport."""
    from unittest.mock import patch

    from netspecter.iot.bacnet import BacnetAuditor
    from netspecter.iot.coap import CoapAuditor
    from netspecter.iot.engine import AsyncIotAuditor
    from netspecter.iot.modbus import ModbusAuditor
    from netspecter.iot.models import (
        BacnetDeviceInfo,
        CoapDeviceInfo,
        IotDeviceType,
        IotProtocol,
        IotSecurityReport,
        ModbusDeviceInfo,
        MqttBrokerInfo,
        S7DeviceInfo,
    )
    from netspecter.iot.mqtt import MqttAuditor
    from netspecter.iot.s7comm import S7commAuditor

    # 1. Full Scan
    mock_rep = IotSecurityReport(
        target="192.168.1.50",
        detected_protocols=[IotProtocol.MODBUS_TCP, IotProtocol.MQTT],
        device_type=IotDeviceType.PLC,
        risk_score=8.0,
    )
    with patch.object(AsyncIotAuditor, "audit_target", return_value=mock_rep):
        scan_res = client.post("/api/iot/scan", json={"target": "192.168.1.50", "timeout": 2.0})
        assert scan_res.status_code == 200
        data = scan_res.json()
        assert data["target"] == "192.168.1.50"
        assert "modbus" in data["detected_protocols"]

    # 2. Modbus
    fake_modbus = ModbusDeviceInfo(unit_id=1, vendor_name="Schneider Electric")
    with patch.object(ModbusAuditor, "probe", return_value=(fake_modbus, [])):
        res = client.post(
            "/api/iot/modbus", json={"target": "192.168.1.50", "port": 502, "unit_id": 1}
        )
        assert res.status_code == 200
        assert res.json()["modbus"]["vendor_name"] == "Schneider Electric"

    # 3. MQTT
    fake_mqtt = MqttBrokerInfo(port=1883, connected_cleanly=True, anonymous_access_allowed=True)
    with patch.object(MqttAuditor, "probe", return_value=(fake_mqtt, [])):
        res = client.post(
            "/api/iot/mqtt", json={"target": "192.168.1.50", "port": 1883, "use_tls": False}
        )
        assert res.status_code == 200
        assert res.json()["mqtt"]["anonymous_access_allowed"] is True

    # 4. BACnet
    fake_bacnet = BacnetDeviceInfo(vendor_name="Johnson Controls", vendor_id=5)
    with patch.object(BacnetAuditor, "probe", return_value=(fake_bacnet, [])):
        res = client.post("/api/iot/bacnet", json={"target": "192.168.1.50", "port": 47808})
        assert res.status_code == 200
        assert res.json()["bacnet"]["vendor_name"] == "Johnson Controls"

    # 5. CoAP
    fake_coap = CoapDeviceInfo(discovered_resources=["/temp", "/humidity"])
    with patch.object(CoapAuditor, "probe", return_value=(fake_coap, [])):
        res = client.post("/api/iot/coap", json={"target": "192.168.1.50", "port": 5683})
        assert res.status_code == 200
        assert "/temp" in res.json()["coap"]["discovered_resources"]

    # 6. S7comm
    fake_s7 = S7DeviceInfo(module_type="CPU 315-2 DP", system_name="SIMATIC S7-300")
    with patch.object(S7commAuditor, "probe", return_value=(fake_s7, [])):
        res = client.post(
            "/api/iot/s7", json={"target": "192.168.1.50", "port": 102, "rack": 0, "slot": 2}
        )
        assert res.status_code == 200
        assert res.json()["s7"]["module_type"] == "CPU 315-2 DP"
