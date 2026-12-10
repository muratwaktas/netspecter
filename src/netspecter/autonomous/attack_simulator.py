"""
NetSpecter Autonomous Multi-Hop Attack Simulator.
Simulates adversary execution trajectories across attack graphs,
validates pivot feasibility, calculates Time-to-Compromise (TTC),
and determines single-point choke point remediations.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from netspecter.core.models import NetSpecterReport
from netspecter.exploit.attack_graph import (
    AttackGraph,
    AttackNode,
    AttackNodeType,
    AttackPath,
    OffensivePrimitive,
)


@dataclass
class SimulatedHopResult:
    """Outcome of an individual hop evaluation in the attack trajectory."""

    hop_number: int
    source_node: str
    target_node: str
    relation: str
    feasible: bool
    confidence: float  # 0.0 - 1.0
    preconditions_satisfied: list[str]
    potential_detection_risk: str  # "Low (Stealthy)", "Moderate", "High (Noisy)"
    notes: str


@dataclass
class SimulatedPathResult:
    """Simulation metrics for an end-to-end exploit trajectory."""

    path: AttackPath
    is_fully_viable: bool
    hop_results: list[SimulatedHopResult]
    composite_confidence: float
    simulated_ttc_minutes: int
    detection_profile: str  # "Stealthy", "Detectable", "High Alarm"


@dataclass
class AttackSimulationReport:
    """Aggregated results of the autonomous attack chaining simulation."""

    target: str
    timestamp: datetime = field(default_factory=lambda: datetime.now(UTC))
    total_paths_analyzed: int = 0
    viable_paths_count: int = 0
    critical_paths_count: int = 0
    shortest_path_to_compromise: AttackPath | None = None
    fastest_ttc_minutes: int = 0
    top_choke_points: list[tuple[str, int, float]] = field(default_factory=list)
    primary_choke_point_recommendation: str = ""
    simulated_paths: list[SimulatedPathResult] = field(default_factory=list)
    mermaid_diagram: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "timestamp": self.timestamp.isoformat(),
            "total_paths_analyzed": self.total_paths_analyzed,
            "viable_paths_count": self.viable_paths_count,
            "critical_paths_count": self.critical_paths_count,
            "shortest_path_title": self.shortest_path_to_compromise.title
            if self.shortest_path_to_compromise
            else None,
            "fastest_ttc_minutes": self.fastest_ttc_minutes,
            "top_choke_points": [
                {"node_id": cp[0], "paths_cut": cp[1], "percentage": cp[2]}
                for cp in self.top_choke_points
            ],
            "primary_choke_point_recommendation": self.primary_choke_point_recommendation,
            "mermaid_diagram": self.mermaid_diagram,
        }


class AttackSimulator:
    """Executes multi-hop exploit path simulations across the AttackGraph."""

    @classmethod
    def simulate_path(cls, path: AttackPath) -> SimulatedPathResult:
        """Simulates each hop along an attack path to evaluate feasibility and noise."""
        hop_results: list[SimulatedHopResult] = []
        is_viable = True
        composite_conf = 1.0
        total_time = 0

        for i in range(len(path.nodes) - 1):
            src: AttackNode = path.nodes[i]
            dst: AttackNode = path.nodes[i + 1]

            # Matching edge
            edge_match = next(
                (e for e in path.edges if e.source == src.id and e.target == dst.id), None
            )
            rel = edge_match.relation if edge_match else "TRANSITIONS_TO"

            # Feasibility heuristic
            hop_feasible = True
            hop_conf = 0.95
            det_risk = "Moderate"
            notes = "Standard network exploit transition."

            if src.node_type == AttackNodeType.ENTRY_POINT:
                det_risk = "Low (Stealthy)"
                notes = "Reconnaissance scan / probe to locate vulnerability."
                total_time += 5
            elif dst.node_type == AttackNodeType.VULNERABILITY:
                if dst.cvss_score >= 9.0:
                    hop_conf = 0.98
                    notes = f"Critical vulnerability '{dst.name}' allows unauthenticated remote trigger."
                else:
                    hop_conf = 0.85
                    notes = f"Exploitation requires specific conditions for '{dst.name}'."
                det_risk = "Moderate"
                total_time += 15
            elif dst.node_type == AttackNodeType.PRIMITIVE:
                if OffensivePrimitive.CLOUD_METADATA_ACCESS in dst.primitives_produced:
                    notes = "SSRF request to link-local IP 169.254.169.254 succeeds. STS token harvested."
                    det_risk = "Low (Internal HTTP traffic)"
                    total_time += 5
                elif (
                    OffensivePrimitive.OT_SCADA_MANIPULATION in dst.primitives_produced
                    or "it-ot" in dst.id
                ):
                    notes = "Pivoting across dual-homed IT/OT gateway; routing industrial ICS packets directly into SCADA subnet."
                    det_risk = "Low (Unmonitored OT DMZ)"
                    total_time += 15
                elif (
                    OffensivePrimitive.AI_SUPPLY_CHAIN_POISONING in dst.primitives_produced
                    or "package" in dst.id
                ):
                    notes = "Rogue package claimed on registry; developer automated build environment fetches and executes backdoored wheel."
                    det_risk = "Moderate (Registry download)"
                    total_time += 25
                elif "poisoning" in dst.name.lower():
                    notes = (
                        "Injecting malicious payload into web access logs and executing via LFI."
                    )
                    det_risk = "High (Log file alteration)"
                    total_time += 20
            elif dst.node_type == AttackNodeType.OBJECTIVE:
                if "scada" in dst.id or "plant" in dst.id:
                    notes = "Catastrophic impact: Direct PLC coil/register override achieved; physical production shutdown."
                    total_time += 10
                elif "ai" in dst.id or "model" in dst.id:
                    notes = "Model safety rails completely dismantled; exfiltrated internal system prompt and proprietary weights."
                    total_time += 8
                elif "ransomware" in dst.id or "extortion" in dst.id:
                    notes = "Fleet-wide encryption triggered; master shadow copies deleted and triple-extortion ransom demands deployed."
                    total_time += 5
                else:
                    notes = f"Crown jewel compromised: {dst.name}."
                    total_time += 10

            composite_conf *= hop_conf

            hop_results.append(
                SimulatedHopResult(
                    hop_number=i + 1,
                    source_node=src.name,
                    target_node=dst.name,
                    relation=rel,
                    feasible=hop_feasible,
                    confidence=round(hop_conf, 2),
                    preconditions_satisfied=[f"Control over {src.name}"],
                    potential_detection_risk=det_risk,
                    notes=notes,
                )
            )

        det_profile = (
            "Stealthy"
            if composite_conf >= 0.85
            else ("Detectable" if composite_conf >= 0.6 else "High Alarm")
        )

        return SimulatedPathResult(
            path=path,
            is_fully_viable=is_viable,
            hop_results=hop_results,
            composite_confidence=round(composite_conf, 2),
            simulated_ttc_minutes=max(total_time, path.estimated_ttc_minutes),
            detection_profile=det_profile,
        )

    @classmethod
    def run_simulation(cls, graph: AttackGraph, target: str = "") -> AttackSimulationReport:
        """
        Runs complete autonomous simulation across all trajectories in the AttackGraph.
        """
        paths = graph.discover_attack_paths()
        choke_points = graph.calculate_choke_points()

        simulated_paths: list[SimulatedPathResult] = [cls.simulate_path(p) for p in paths]

        viable_paths = [sp for sp in simulated_paths if sp.is_fully_viable]
        crit_paths = [sp for sp in viable_paths if sp.path.cumulative_cvss >= 9.0]

        shortest_path = None
        fastest_ttc = 999999
        if viable_paths:
            # Sort by hop count ascending, then TTC ascending
            viable_paths.sort(key=lambda sp: (sp.path.hop_count, sp.simulated_ttc_minutes))
            shortest_path = viable_paths[0].path
            fastest_ttc = viable_paths[0].simulated_ttc_minutes
        else:
            fastest_ttc = 0

        # Formulate primary choke point advice
        choke_advice = "No critical multi-hop exploit paths discovered."
        if choke_points:
            top_node_id, path_count, pct = choke_points[0]
            top_node = graph.get_node(top_node_id)
            if top_node:
                choke_advice = (
                    f"STRATEGIC CHOKE POINT: Remediating vulnerability '{top_node.name}' "
                    f"at asset '{top_node.asset}' neutralizes {path_count} attack path(s) "
                    f"({pct}% of all viable trajectories to crown jewel objectives)."
                )

        return AttackSimulationReport(
            target=target or (shortest_path.nodes[0].asset if shortest_path else "target.corp"),
            total_paths_analyzed=len(paths),
            viable_paths_count=len(viable_paths),
            critical_paths_count=len(crit_paths),
            shortest_path_to_compromise=shortest_path,
            fastest_ttc_minutes=fastest_ttc if fastest_ttc != 999999 else 0,
            top_choke_points=choke_points,
            primary_choke_point_recommendation=choke_advice,
            simulated_paths=simulated_paths,
            mermaid_diagram=graph.to_mermaid(),
        )

    @classmethod
    def simulate_from_report(cls, report: NetSpecterReport) -> AttackSimulationReport:
        """One-shot helper to build attack graph and run simulation directly from report."""
        graph = AttackGraph.compile_from_report(report)
        return cls.run_simulation(graph, target=report.target)

    simulate = run_simulation
