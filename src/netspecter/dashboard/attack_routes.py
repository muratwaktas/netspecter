"""
NetSpecter Attack Graph & Multi-Hop Exploit Simulation API Routes.
Provides endpoints for retrieving compiled attack graphs, running adversary trajectory
simulations, calculating Time-to-Compromise (TTC), determining critical choke points,
and simulating 'what-if' patch scenarios.
"""

from __future__ import annotations

import copy
import logging
from typing import Any

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel

from netspecter.autonomous.attack_simulator import AttackSimulator
from netspecter.core.models import NetSpecterReport
from netspecter.dashboard.storage import scan_storage
from netspecter.exploit.attack_graph import AttackGraph
from netspecter.remediation.engine import AutonomousRemediationEngine

logger = logging.getLogger(__name__)

attack_router = APIRouter(prefix="/api/attack", tags=["Attack Graph & Simulation"])


class PatchSimulationRequest(BaseModel):
    """Parameters for what-if patch simulation."""

    node_id: str | None = None
    cve_id: str | None = None


@attack_router.get("/graph/{scan_id}")
async def get_scan_attack_graph(
    scan_id: str,
    include_raw_findings: bool = Query(default=False),
) -> dict[str, Any]:
    """
    Retrieves the compiled multi-hop Attack Graph for a completed scan,
    formatted as Cytoscape/D3 graph elements (nodes and edges).
    """
    report = await _resolve_scan_report(scan_id)
    if not report:
        raise HTTPException(status_code=404, detail=f"Scan report for '{scan_id}' not found.")

    graph = AttackGraph.compile_from_report(report)
    graph_dict = graph.to_dict()

    # Cytoscape-compatible JSON structure
    cy_elements: list[dict[str, Any]] = []

    for n in graph.nodes.values():
        cy_elements.append(
            {
                "group": "nodes",
                "data": {
                    "id": n.id,
                    "label": n.name,
                    "type": n.node_type.value,
                    "asset": n.asset,
                    "severity": n.severity.value,
                    "cvss": n.cvss_score,
                    "cve_id": n.metadata.get("cve_id"),
                    "is_cisa_kev": n.metadata.get("is_cisa_kev", False),
                    "epss_score": n.metadata.get("epss_score"),
                    "ransomware_cartels": n.metadata.get("ransomware_cartels", []),
                    "port": n.metadata.get("port"),
                    "service": n.metadata.get("service"),
                },
            }
        )

    for edge in graph_dict.get("edges", []):
        cy_elements.append(
            {
                "group": "edges",
                "data": {
                    "id": f"e_{edge['source']}_{edge['target']}",
                    "source": edge["source"],
                    "target": edge["target"],
                    "relation": edge["relation"],
                    "weight": edge.get("weight", 1.0),
                    "condition": edge.get("condition", ""),
                },
            }
        )

    res: dict[str, Any] = {
        "scan_id": scan_id,
        "target": report.target,
        "total_nodes": len(graph.nodes),
        "total_edges": len(graph.edges),
        "total_attack_paths": len(graph.discover_attack_paths()),
        "elements": cy_elements,
        "raw_graph": graph_dict,
        "mermaid": graph.to_mermaid(),
    }

    if include_raw_findings:
        res["findings_count"] = len(report.all_findings)

    return res


@attack_router.get("/simulation/{scan_id}")
async def get_attack_simulation(scan_id: str) -> dict[str, Any]:
    """
    Executes the autonomous adversary trajectory simulation across the scan's attack graph.
    Computes Time-to-Compromise (TTC), detection risk profile, and top choke-point mitigations.
    """
    report = await _resolve_scan_report(scan_id)
    if not report:
        raise HTTPException(status_code=404, detail=f"Scan report for '{scan_id}' not found.")

    graph = AttackGraph.compile_from_report(report)
    sim_report = AttackSimulator.run_simulation(graph, target=report.target)
    sim_dict = sim_report.to_dict()

    # Enrich with actionable turnkey remediation recommendations
    rem_bundle = AutonomousRemediationEngine.synthesize_patches(
        report.all_findings,
        target=report.target,
    )

    sim_dict["remediation_summary"] = rem_bundle.summary
    sim_dict["available_patches_count"] = len(rem_bundle.patches)
    sim_dict["patches"] = [p.model_dump(mode="json") for p in rem_bundle.patches]
    sim_dict["ansible_playbook"] = rem_bundle.ansible_playbook

    return sim_dict


@attack_router.post("/simulation/{scan_id}/what-if")
async def simulate_patch_scenario(
    scan_id: str,
    req: PatchSimulationRequest,
) -> dict[str, Any]:
    """
    Simulates applying a patch to a specific node or CVE.
    Recalculates the attack graph topology and reports the number of attack paths severed.
    """
    report = await _resolve_scan_report(scan_id)
    if not report:
        raise HTTPException(status_code=404, detail=f"Scan report for '{scan_id}' not found.")

    # Base graph
    baseline_graph = AttackGraph.compile_from_report(report)
    baseline_sim = AttackSimulator.run_simulation(baseline_graph, target=report.target)

    # Filter findings to simulate patch
    filtered_findings = []
    for f in report.all_findings:
        if req.cve_id and (f.cve_id == req.cve_id or f.cve == req.cve_id):
            continue
        if req.node_id and (req.node_id in f.id or req.node_id in f.title):
            continue
        filtered_findings.append(f)

    # Synthesize patched graph
    patched_report = copy.copy(report)
    patched_report.all_findings = filtered_findings
    patched_report.calculate_summary()

    patched_graph = AttackGraph.compile_from_report(patched_report)
    patched_sim = AttackSimulator.run_simulation(patched_graph, target=report.target)

    paths_severed = max(0, baseline_sim.viable_paths_count - patched_sim.viable_paths_count)
    critical_severed = max(0, baseline_sim.critical_paths_count - patched_sim.critical_paths_count)

    effectiveness_pct = 0.0
    if baseline_sim.viable_paths_count > 0:
        effectiveness_pct = round((paths_severed / baseline_sim.viable_paths_count) * 100, 1)

    return {
        "scan_id": scan_id,
        "patched_target": req.node_id or req.cve_id or "Selected Node",
        "baseline_paths": baseline_sim.viable_paths_count,
        "patched_paths": patched_sim.viable_paths_count,
        "paths_severed": paths_severed,
        "critical_paths_severed": critical_severed,
        "risk_reduction_percentage": effectiveness_pct,
        "baseline_ttc_minutes": baseline_sim.fastest_ttc_minutes,
        "patched_ttc_minutes": patched_sim.fastest_ttc_minutes,
        "residual_risk": "MINIMAL" if patched_sim.viable_paths_count == 0 else "RESIDUAL",
    }


@attack_router.get("/remediations/{scan_id}")
async def get_scan_remediations(scan_id: str) -> dict[str, Any]:
    """
    Returns turnkey, machine-executable remediation scripts (Bash, Nginx, Apache)
    and the consolidated Ansible Playbook tailored for the findings of a scan.
    """
    report = await _resolve_scan_report(scan_id)
    if not report:
        raise HTTPException(status_code=404, detail=f"Scan report for '{scan_id}' not found.")

    bundle = AutonomousRemediationEngine.synthesize_patches(
        report.all_findings,
        target=report.target,
    )
    return bundle.model_dump(mode="json")


# -----------------------------------------------------------------------------
# Internal Helpers
# -----------------------------------------------------------------------------


async def _resolve_scan_report(scan_id: str) -> NetSpecterReport | None:
    """Retrieves NetSpecterReport for given scan ID or fallback to latest completed scan."""
    resolved_id = scan_id
    if resolved_id == "latest":
        scans = await scan_storage.list_scans()
        if not scans:
            return None
        resolved_id = scans[0].id or scans[0].scan_id or ""

    detail = await scan_storage.get_scan(resolved_id)
    if not detail or not detail.report_data:
        return None

    try:
        return NetSpecterReport.model_validate(detail.report_data)
    except Exception:
        return None
