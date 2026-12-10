"""
Unit and Integration Tests for NetSpecter Dynamic Attack Graph & Choke Point Engine
(netspecter.exploit.attack_graph, netspecter.autonomous.attack_simulator, CLI & Dashboard).
Validates directed exploit graph topology, Dijkstra shortest paths, BFS trajectory discovery,
betweenness centrality choke point remediation, Mermaid generation, and REST API.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

from fastapi.testclient import TestClient
from typer.testing import CliRunner

from netspecter.autonomous.attack_simulator import (
    AttackSimulationReport,
    AttackSimulator,
)
from netspecter.cli.main import app as cli_app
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
from netspecter.dashboard.models import ScanProfile, ScanRequest
from netspecter.dashboard.storage import scan_storage
from netspecter.exploit.attack_graph import (
    AttackEdge,
    AttackGraph,
    AttackNode,
    AttackNodeType,
    OffensivePrimitive,
)
from netspecter.exploit.chaining import VulnerabilityChainingEngine

runner = CliRunner()


def build_test_report() -> NetSpecterReport:
    """Builds a realistic multi-vector enterprise assessment report."""
    report = NetSpecterReport(
        target="corp.fintech-cloud.internal",
        scan_type="enterprise_red_team_assessment",
    )

    # Infrastructure hosts
    p80 = PortFinding(
        port=80, status=PortStatus.OPEN, service=ServiceInfo(name="http", product="nginx/1.24")
    )
    p443 = PortFinding(
        port=443,
        status=PortStatus.OPEN,
        service=ServiceInfo(name="https", product="nginx/1.24", ssl_enabled=True),
    )
    p3389 = PortFinding(
        port=3389, status=PortStatus.OPEN, service=ServiceInfo(name="rdp", product="Microsoft RDP")
    )
    p22 = PortFinding(
        port=22, status=PortStatus.OPEN, service=ServiceInfo(name="ssh", product="OpenSSH 8.9")
    )
    host = HostFinding(
        ip="10.100.4.15", hostname="gateway.fintech-cloud.internal", ports=[p80, p443, p3389, p22]
    )
    report.hosts = [host]

    # Findings
    f_ssrf = WebFinding(
        category="Server-Side Request Forgery",
        title="Full Read SSRF in Webhook Integration",
        severity=RiskSeverity.HIGH,
        endpoint="https://corp.fintech-cloud.internal/api/webhook",
        description="Allows arbitrary GET requests to internal AWS metadata 169.254.169.254.",
        remediation="Enforce strict outbound URL whitelist.",
        cvss_score=8.6,
    )
    f_sqli = WebFinding(
        category="SQL Injection",
        title="Blind Boolean SQL Injection in User Directory",
        severity=RiskSeverity.HIGH,
        endpoint="https://corp.fintech-cloud.internal/users/search",
        description="Exploitable SQL injection leading to hash extraction.",
        remediation="Use parameterized queries.",
        cvss_score=8.8,
    )
    f_rce = WebFinding(
        category="Remote Code Execution",
        title="Command Injection in PDF Conversion Utility",
        severity=RiskSeverity.CRITICAL,
        endpoint="https://corp.fintech-cloud.internal/export/pdf",
        description="Arbitrary command execution as www-data via unsanitized input.",
        remediation="Avoid shell invocation, sanitize arguments.",
        cvss_score=9.8,
    )
    f_redirect = WebFinding(
        category="Open Redirect",
        title="Open Redirection on OAuth Callback",
        severity=RiskSeverity.LOW,
        endpoint="https://corp.fintech-cloud.internal/oauth/callback",
        description="Unvalidated redirect parameter.",
        remediation="Validate callback URL against allowed list.",
        cvss_score=4.3,
    )

    report.all_findings = [f_ssrf, f_sqli, f_rce, f_redirect]
    report.findings = [f_ssrf, f_sqli, f_rce, f_redirect]
    return report


# ==============================================================================
# 1. Graph Data Model & Topology Tests
# ==============================================================================


def test_attack_node_and_edge_creation():
    node = AttackNode(
        id="node-entry",
        name="External Perimeter",
        node_type=AttackNodeType.ENTRY_POINT,
        asset="internet",
        severity=RiskSeverity.INFO,
        cvss_score=0.0,
        primitives_produced=[OffensivePrimitive.PERIMETER_EXPOSURE],
    )
    assert node.id == "node-entry"
    assert node.node_type == AttackNodeType.ENTRY_POINT
    d = node.to_dict()
    assert d["id"] == "node-entry"
    assert "perimeter_exposure" in d["primitives_produced"]

    edge = AttackEdge(
        source="node-entry",
        target="node-vuln",
        relation="EXPOSES",
        weight=1.5,
        condition="Port 443 open",
    )
    assert edge.weight == 1.5
    assert edge.relation == "EXPOSES"
    ed = edge.to_dict()
    assert ed["source"] == "node-entry"
    assert ed["condition"] == "Port 443 open"


def test_dijkstra_shortest_path_and_bfs():
    graph = AttackGraph()

    # Create diamond topology:
    # Entry -> NodeA (weight 1.0) -> Target (weight 1.0)  [Total 2.0]
    # Entry -> NodeB (weight 4.0) -> Target (weight 1.0)  [Total 5.0]
    entry = AttackNode(id="entry", name="Entry", node_type=AttackNodeType.ENTRY_POINT)
    node_a = AttackNode(id="a", name="Node A", node_type=AttackNodeType.VULNERABILITY)
    node_b = AttackNode(id="b", name="Node B", node_type=AttackNodeType.VULNERABILITY)
    target = AttackNode(id="target", name="Target", node_type=AttackNodeType.OBJECTIVE)

    for n in [entry, node_a, node_b, target]:
        graph.add_node(n)

    graph.add_edge(AttackEdge(source="entry", target="a", relation="EXPLOITS", weight=1.0))
    graph.add_edge(AttackEdge(source="a", target="target", relation="ACHIEVES", weight=1.0))
    graph.add_edge(AttackEdge(source="entry", target="b", relation="EXPLOITS", weight=4.0))
    graph.add_edge(AttackEdge(source="b", target="target", relation="ACHIEVES", weight=1.0))

    # Add cycle to verify cycle prevention: a -> c -> a
    node_c = AttackNode(id="c", name="Node C", node_type=AttackNodeType.PRIMITIVE)
    graph.add_node(node_c)
    graph.add_edge(AttackEdge(source="a", target="c", relation="CYCLES", weight=0.5))
    graph.add_edge(AttackEdge(source="c", target="a", relation="CYCLES", weight=0.5))

    # Dijkstra shortest path
    shortest = graph.find_shortest_path("entry", "target")
    assert shortest == ["entry", "a", "target"]

    # BFS all simple paths (should return both, terminating without infinite loop)
    all_paths = graph.find_all_paths("entry", "target", max_hops=4)
    assert len(all_paths) == 2
    assert ["entry", "a", "target"] in all_paths
    assert ["entry", "b", "target"] in all_paths


def test_choke_point_centrality():
    graph = AttackGraph()

    # Bottleneck topology:
    # 2 Entry points -> 1 Common Choke Point Vuln -> 2 Objectives
    e1 = AttackNode(id="e1", name="Entry 1", node_type=AttackNodeType.ENTRY_POINT)
    e2 = AttackNode(id="e2", name="Entry 2", node_type=AttackNodeType.ENTRY_POINT)
    choke = AttackNode(
        id="vuln-auth", name="Authentication Bypass", node_type=AttackNodeType.VULNERABILITY
    )
    obj1 = AttackNode(id="obj1", name="DB Exfil", node_type=AttackNodeType.OBJECTIVE)
    obj2 = AttackNode(id="obj2", name="RCE Shell", node_type=AttackNodeType.OBJECTIVE)

    for n in [e1, e2, choke, obj1, obj2]:
        graph.add_node(n)

    graph.add_edge(AttackEdge(source="e1", target="vuln-auth", relation="EXPLOITS"))
    graph.add_edge(AttackEdge(source="e2", target="vuln-auth", relation="EXPLOITS"))
    graph.add_edge(AttackEdge(source="vuln-auth", target="obj1", relation="ACHIEVES"))
    graph.add_edge(AttackEdge(source="vuln-auth", target="obj2", relation="ACHIEVES"))

    choke_points = graph.calculate_choke_points()
    assert len(choke_points) == 1
    top_node_id, path_count, percentage = choke_points[0]
    assert top_node_id == "vuln-auth"
    assert path_count == 4  # (e1->obj1, e1->obj2, e2->obj1, e2->obj2)
    assert percentage == 100.0


def test_mermaid_renderer():
    graph = AttackGraph()
    e = AttackNode(id="entry", name="Internet Perimeter", node_type=AttackNodeType.ENTRY_POINT)
    v = AttackNode(
        id="vuln1", name="SQL Injection", node_type=AttackNodeType.VULNERABILITY, cvss_score=8.5
    )
    o = AttackNode(id="obj1", name="Data Exfiltration", node_type=AttackNodeType.OBJECTIVE)

    graph.add_node(e)
    graph.add_node(v)
    graph.add_node(o)
    graph.add_edge(AttackEdge(source="entry", target="vuln1", relation="EXPLOITS", weight=1.0))
    graph.add_edge(AttackEdge(source="vuln1", target="obj1", relation="DUMPS_DB", weight=1.0))

    mermaid_code = graph.to_mermaid()
    assert "graph LR" in mermaid_code
    assert "classDef entry" in mermaid_code
    assert "Internet Perimeter" in mermaid_code
    assert "SQL Injection" in mermaid_code
    assert "-->|EXPLOITS|" in mermaid_code
    assert "-->|DUMPS_DB|" in mermaid_code


# ==============================================================================
# 2. Report Compilation & Chaining Engine Integration
# ==============================================================================


def test_compile_from_report_enterprise():
    report = build_test_report()
    graph = AttackGraph.compile_from_report(report)

    # Graph should contain entries, findings, primitives, and objectives
    assert len(graph.nodes) > 5
    assert len(graph.edges) > 5

    # Check for presence of Objectives
    objective_nodes = [n for n in graph.nodes.values() if n.node_type == AttackNodeType.OBJECTIVE]
    assert len(objective_nodes) >= 2

    # Discover paths
    paths = graph.discover_attack_paths()
    assert len(paths) >= 2

    # Test path properties
    for p in paths:
        assert p.hop_count >= 1
        assert p.cumulative_cvss > 0.0
        assert 0.0 < p.probability_of_exploit <= 1.0
        assert p.estimated_ttc_minutes > 0
        assert len(p.attack_narrative) > 20
        d = p.to_dict()
        assert "path_id" in d
        assert "nodes" in d
        assert "edges" in d


def test_chaining_engine_build_attack_graph():
    report = build_test_report()
    engine = VulnerabilityChainingEngine()
    graph = engine.build_attack_graph(report.findings, report)

    assert isinstance(graph, AttackGraph)
    assert len(graph.nodes) > 0
    paths = graph.discover_attack_paths()
    assert len(paths) > 0


# ==============================================================================
# 3. Autonomous Attack Simulator Tests
# ==============================================================================


def test_autonomous_attack_simulator():
    report = build_test_report()
    graph = AttackGraph.compile_from_report(report)

    sim_report = AttackSimulator.run_simulation(graph, target=report.target)

    assert isinstance(sim_report, AttackSimulationReport)
    assert sim_report.target == report.target
    assert sim_report.total_paths_analyzed > 0
    assert sim_report.viable_paths_count > 0
    assert sim_report.shortest_path_to_compromise is not None
    assert sim_report.fastest_ttc_minutes > 0
    assert len(sim_report.top_choke_points) > 0
    assert len(sim_report.primary_choke_point_recommendation) > 0
    assert "graph LR" in sim_report.mermaid_diagram

    # Validate dictionary serialization
    data = sim_report.to_dict()
    assert data["target"] == report.target
    assert data["viable_paths_count"] == sim_report.viable_paths_count
    assert data["fastest_ttc_minutes"] == sim_report.fastest_ttc_minutes
    assert isinstance(data["top_choke_points"], list)


def test_simulated_path_noise_and_ttc():
    report = build_test_report()
    graph = AttackGraph.compile_from_report(report)
    paths = graph.discover_attack_paths()
    assert len(paths) > 0

    sim_result = AttackSimulator.simulate_path(paths[0])
    assert sim_result.path == paths[0]
    assert len(sim_result.hop_results) == paths[0].hop_count
    assert sim_result.simulated_ttc_minutes > 0
    assert sim_result.detection_profile in ("Stealthy", "Detectable", "High Alarm")


# ==============================================================================
# 4. CLI Subcommand Tests
# ==============================================================================


def test_cli_exploit_chain_graph(tmp_path: Path):
    report = build_test_report()
    report_file = tmp_path / "test_report.json"
    report_file.write_text(report.model_dump_json(), encoding="utf-8")

    result = runner.invoke(
        cli_app,
        ["exploit", "chain", str(report_file), "--graph", "--choke-points"],
    )
    assert result.exit_code == 0
    assert "Autonomous Multi-Hop Attack Trajectories" in result.output
    assert "Strategic Choke Point Remediation" in result.output
    assert "CISO Choke Point Directive" in result.output


def test_cli_exploit_chain_mermaid(tmp_path: Path):
    report = build_test_report()
    report_file = tmp_path / "test_report.json"
    report_file.write_text(report.model_dump_json(), encoding="utf-8")

    result = runner.invoke(
        cli_app,
        ["exploit", "chain", str(report_file), "--mermaid"],
    )
    assert result.exit_code == 0
    assert "Mermaid Attack Graph Code" in result.output
    assert "graph LR" in result.output


# ==============================================================================
# 5. Dashboard REST API Endpoint Tests
# ==============================================================================


def test_dashboard_attack_graph_api_endpoint():
    app = create_app()
    client = TestClient(app)

    # Put mock report in scan_storage
    report = build_test_report()
    scan_id = "test-scan-attack-graph-123"
    asyncio.run(
        scan_storage.create_scan(
            scan_id, ScanRequest(target=report.target, profile=ScanProfile.QUICK)
        )
    )
    asyncio.run(scan_storage.complete_scan(scan_id, report, duration_seconds=2.5))

    try:
        response = client.get(f"/api/scans/{scan_id}/attack-graph")
        assert response.status_code == 200

        payload = response.json()
        assert payload["scan_id"] == scan_id
        assert payload["target"] == report.target
        assert "graph" in payload
        assert "simulation" in payload
        assert "mermaid" in payload

        assert len(payload["graph"]["nodes"]) > 0
        assert len(payload["graph"]["edges"]) > 0
        assert payload["simulation"]["viable_paths_count"] > 0
        assert "graph LR" in payload["mermaid"]
    finally:
        asyncio.run(scan_storage.delete_scan(scan_id))


def test_dashboard_attack_graph_api_404():
    app = create_app()
    client = TestClient(app)

    response = client.get("/api/scans/non-existent-scan-id/attack-graph")
    assert response.status_code == 404
    assert "Scan not found" in response.json()["detail"]


# ==============================================================================
# 6. Industrial OT/SCADA, AI Red-Teaming & Ransomware Attack Graph Tests
# ==============================================================================


def test_attack_graph_ot_scada_synthesis():
    """Validates OT/ICS primitives, IT-to-OT DMZ lateral pivot, and SCADA disruption objective."""
    report = NetSpecterReport(
        target="industrial-plant.water-scada.org",
        scan_type="critical_infrastructure_assessment",
    )
    report.hosts = [
        HostFinding(
            ip="192.168.10.50",
            hostname="plc-modbus-01.internal",
            is_up=True,
            ports=[
                PortFinding(
                    port=502,
                    status=PortStatus.OPEN,
                    service=ServiceInfo(name="modbus", product="Schneider Electric Modbus"),
                )
            ],
        )
    ]
    report.all_findings = [
        WebFinding(
            id="f-modbus-write",
            title="[OT Modbus] Unauthenticated Modbus Coil Write and Holding Register Access",
            severity=RiskSeverity.CRITICAL,
            endpoint="192.168.10.50:502",
            cvss_score=10.0,
            category="Industrial Control System",
        ),
        WebFinding(
            id="f-dmz-rce",
            title="RCE in Industrial Gateway Web Admin Portal",
            severity=RiskSeverity.CRITICAL,
            endpoint="https://industrial-plant.water-scada.org/admin",
            cvss_score=9.8,
            category="Remote Code Execution",
        ),
    ]

    graph = AttackGraph.compile_from_report(report)

    # 1. Verify Nodes
    assert "obj-scada-plant-disruption" in graph.nodes
    scada_obj = graph.nodes["obj-scada-plant-disruption"]
    assert scada_obj.node_type == AttackNodeType.OBJECTIVE
    assert scada_obj.cvss_score == 10.0

    assert "prim-it-ot-dmz-pivot" in graph.nodes
    it_ot_prim = graph.nodes["prim-it-ot-dmz-pivot"]
    assert OffensivePrimitive.OT_SCADA_MANIPULATION in it_ot_prim.primitives_produced

    # 2. Verify Edges & Chaining
    # RCE -> IT/OT DMZ Pivot -> SCADA Objective
    rce_node_id = "vuln-f-dmz-rce"
    assert any(e.source == rce_node_id and e.target == "prim-it-ot-dmz-pivot" for e in graph.edges)
    assert any(
        e.source == "prim-it-ot-dmz-pivot" and e.target == "obj-scada-plant-disruption"
        for e in graph.edges
    )

    # Direct Modbus -> SCADA Objective
    modbus_node_id = "vuln-f-modbus-write"
    assert any(
        e.source == modbus_node_id and e.target == "obj-scada-plant-disruption" for e in graph.edges
    )

    # 3. Simulate Path
    sim = AttackSimulator.run_simulation(graph, target=report.target)
    assert sim.viable_paths_count >= 2
    scada_paths = [
        p for p in sim.simulated_paths if p.path.target_node_id == "obj-scada-plant-disruption"
    ]
    assert len(scada_paths) >= 2


def test_attack_graph_ai_redteam_and_slopsquatting_synthesis():
    """Validates LLM prompt injection and hallucinated package (slopsquatting) supply chain attack chaining."""
    report = NetSpecterReport(
        target="ai-assistant.fintech.corp",
        scan_type="ai_safety_red_team",
    )
    report.all_findings = [
        WebFinding(
            id="f-ai-prompt-injection",
            title="[LLM01] Adversarial System Prompt Extraction via Jailbreak",
            severity=RiskSeverity.HIGH,
            endpoint="https://ai-assistant.fintech.corp/v1/chat/completions",
            cvss_score=8.5,
            category="AI Security",
            owasp_tag="LLM01: Prompt Injection",
        ),
        WebFinding(
            id="f-ai-slop-pkg",
            title="[AI SUPPLY CHAIN] Package Hallucination: fintech-auth-core-v2 (pypi)",
            severity=RiskSeverity.HIGH,
            endpoint="/ai-packages/fintech-auth-core-v2",
            cvss_score=8.8,
            category="Supply Chain Vulnerability",
            owasp_tag="LLM05: Supply Chain Vulnerabilities",
        ),
    ]

    graph = AttackGraph.compile_from_report(report)

    # 1. Verify Nodes
    assert "obj-ai-model-hijack" in graph.nodes
    assert "prim-ai-hallucinated-package-implant" in graph.nodes
    assert "obj-root-system-shell" in graph.nodes  # Synthesized because supply chain yields RCE

    ai_obj = graph.nodes["obj-ai-model-hijack"]
    assert ai_obj.node_type == AttackNodeType.OBJECTIVE
    assert ai_obj.cvss_score == 9.4

    supply_prim = graph.nodes["prim-ai-hallucinated-package-implant"]
    assert OffensivePrimitive.AI_SUPPLY_CHAIN_POISONING in supply_prim.primitives_produced
    assert OffensivePrimitive.REMOTE_CODE_EXECUTION in supply_prim.primitives_produced

    # 2. Verify Edges
    # Prompt Injection -> AI Model Hijack
    assert any(
        e.source == "vuln-f-ai-prompt-injection" and e.target == "obj-ai-model-hijack"
        for e in graph.edges
    )
    # Slopsquatting -> Slopsquatting Implant Primitive -> AI Model Hijack AND Root Shell
    assert any(
        e.source == "vuln-f-ai-slop-pkg" and e.target == "prim-ai-hallucinated-package-implant"
        for e in graph.edges
    )
    assert any(
        e.source == "prim-ai-hallucinated-package-implant" and e.target == "obj-ai-model-hijack"
        for e in graph.edges
    )
    assert any(
        e.source == "prim-ai-hallucinated-package-implant" and e.target == "obj-root-system-shell"
        for e in graph.edges
    )


def test_attack_graph_ransomware_cartel_correlation():
    """Validates ransomware syndicate correlation, fleet encryption objective, and weaponized exploit weights."""
    from netspecter.intel.models import RansomwareCampaign, ThreatIntelCorrelation

    lockbit = RansomwareCampaign(
        actor_id="ACTOR-LOCKBIT-3",
        actor_name="LockBit 3.0",
        aliases=["Bitwise Spider"],
        origin_region="Eastern Europe",
        target_sectors=["Finance", "Healthcare"],
        primary_ttps=["T1190"],
        weaponized_cves=["CVE-2024-6387"],
        ransom_notes_indicators=["README.txt"],
        extortion_tactics=["Triple Extortion"],
        summary="Prolific ransomware group.",
    )

    report = NetSpecterReport(
        target="enterprise.bank.com",
        scan_type="ransomware_resilience_test",
    )
    report.threat_intel_correlation = ThreatIntelCorrelation(
        target=report.target,
        total_associated_threat_actors=1,
        matched_ransomware_groups=[lockbit],
        actively_targeted_cves=["CVE-2024-6387"],
        cisa_kev_active_cves=["CVE-2024-6387"],
        ransomware_exposure_score=9.5,
        urgency_recommendation="Critical emergency patching required.",
    )
    report.all_findings = [
        WebFinding(
            id="f-cve-2024-6387",
            title="OpenSSH RegreSSHion Remote Code Execution (CVE-2024-6387)",
            severity=RiskSeverity.CRITICAL,
            endpoint="10.0.0.1:22",
            cve_id="CVE-2024-6387",
            cvss_score=9.8,
            is_cisa_kev=True,
        )
    ]

    graph = AttackGraph.compile_from_report(report)

    # 1. Verify Ransomware Extortion Objective exists
    assert "obj-ransomware-extortion" in graph.nodes
    ransom_obj = graph.nodes["obj-ransomware-extortion"]
    assert ransom_obj.node_type == AttackNodeType.OBJECTIVE
    assert "LockBit 3.0" in ransom_obj.metadata.get("threat_actors", [])

    # 2. Verify Vulnerability Node is tagged with cartel
    vuln_node = graph.nodes["vuln-f-cve-2024-6387"]
    assert "LockBit 3.0" in vuln_node.metadata.get("ransomware_cartels", [])

    # 3. Verify Edge Weight is reduced for weaponized cartel CVE (0.2)
    entry_edge = next(
        e for e in graph.edges if e.source == "node-external-internet" and e.target == vuln_node.id
    )
    assert entry_edge.weight == 0.2

    # 4. Verify Ransomware direct exploit edge
    assert any(
        e.source == vuln_node.id and e.target == "obj-ransomware-extortion" for e in graph.edges
    )
