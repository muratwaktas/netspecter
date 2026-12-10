"""
NetSpecter Cross-Cloud Attack Graph Engine.
Maps multi-cloud infrastructure assets, IAM principals, exposures, and lateral movement paths
into directed graphs with Cytoscape.js export for interactive SOC dashboard visualization.
"""

from __future__ import annotations

import logging
from collections import deque

from netspecter.cloud.cspm_models import (
    CloudAttackGraph,
    CloudGraphEdge,
    CloudGraphNode,
    CloudResource,
    EscalationChain,
    IAMPrincipal,
    PrivilegeEscalationVector,
)
from netspecter.core.models import RiskSeverity

logger = logging.getLogger("netspecter.cloud.cloud_graph")


class CrossCloudAttackGraphEngine:
    """Constructs and analyzes cross-cloud adversary progression attack graphs."""

    def build_full_attack_graph(
        self,
        resources: list[CloudResource],
        principals: list[IAMPrincipal],
        escalations: list[PrivilegeEscalationVector] | None = None,
        chains: list[EscalationChain] | None = None,
    ) -> CloudAttackGraph:
        """
        Synthesize complete multi-cloud infrastructure and identity attack graph.

        Args:
            resources: Cloud resources (compute, storage, databases, vaults).
            principals: Cloud IAM identities and roles.
            escalations: CIEM escalation vectors.
            chains: Multi-hop escalation paths.

        Returns:
            CloudAttackGraph with nodes, edges, and critical paths.
        """
        nodes: list[CloudGraphNode] = []
        edges: list[CloudGraphEdge] = []
        node_ids: set[str] = set()

        # 1. External Internet Node
        internet_id = "internet_adversary"
        nodes.append(
            CloudGraphNode(
                id=internet_id,
                label="Internet / External Threat",
                node_type="INTERNET",
                provider="External",
                risk_level=RiskSeverity.INFO,
                metadata={"threat_source": "Unauthenticated Internet"},
            )
        )
        node_ids.add(internet_id)

        # 2. Add Cloud Resources
        for r in resources:
            r_id = f"res_{r.id}"
            node_ids.add(r_id)

            # Determine baseline risk based on exposure and encryption
            if r.public_access:
                risk = RiskSeverity.CRITICAL
            elif not r.encrypted or not r.imds_v2_required:
                risk = RiskSeverity.HIGH
            else:
                risk = RiskSeverity.LOW

            nodes.append(
                CloudGraphNode(
                    id=r_id,
                    label=f"{r.resource_type.value}: {r.name}",
                    node_type="RESOURCE",
                    provider=r.provider.value,
                    risk_level=risk,
                    metadata={
                        "type": r.resource_type.value,
                        "region": r.region,
                        "public": r.public_access,
                        "encrypted": r.encrypted,
                    },
                )
            )

            # If resource is public, link from Internet
            if r.public_access:
                edges.append(
                    CloudGraphEdge(
                        source=internet_id,
                        target=r_id,
                        relationship="EXPOSED_TO",
                        action="Public Ingress / Data Leak",
                        is_escalation=True,
                    )
                )

            # If compute has instance profile or service account attached
            attached_principal = r.configuration.get("iam_instance_profile") or r.configuration.get(
                "service_account"
            )
            if attached_principal:
                target_p_id = f"p_{attached_principal}"
                edges.append(
                    CloudGraphEdge(
                        source=r_id,
                        target=target_p_id,
                        relationship="HOSTS_IDENTITY",
                        action="IMDS Metadata Credential Ingestion",
                        is_escalation=True,
                    )
                )

        # 3. Add IAM Principals
        for p in principals:
            p_id = f"p_{p.name}"
            if p_id not in node_ids:
                node_ids.add(p_id)
                nodes.append(
                    CloudGraphNode(
                        id=p_id,
                        label=f"{p.principal_type.value.upper()}: {p.name}",
                        node_type="PRINCIPAL",
                        provider=p.provider.value,
                        risk_level=RiskSeverity.CRITICAL if p.is_admin else RiskSeverity.LOW,
                        metadata={
                            "principal_type": p.principal_type.value,
                            "is_admin": p.is_admin,
                            "arn": p.arn_or_id,
                        },
                    )
                )

            # Role assumption edges
            for target_role in p.assumable_roles:
                target_role_id = f"p_{target_role}"
                edges.append(
                    CloudGraphEdge(
                        source=p_id,
                        target=target_role_id,
                        relationship="CAN_ASSUME",
                        action="sts:AssumeRole",
                        is_escalation=True,
                    )
                )

        # 4. Add Privilege Escalation Edges
        admin_crown_jewel_id = "target_crown_jewels"
        nodes.append(
            CloudGraphNode(
                id=admin_crown_jewel_id,
                label="Crown Jewels / Full Cloud Takeover",
                node_type="OBJECTIVE",
                provider="Multi-Cloud",
                risk_level=RiskSeverity.CRITICAL,
                metadata={"objective": "Tenant Administrative Compromise"},
            )
        )
        node_ids.add(admin_crown_jewel_id)

        # Link admin principals directly to crown jewels
        for p in principals:
            if p.is_admin:
                edges.append(
                    CloudGraphEdge(
                        source=f"p_{p.name}",
                        target=admin_crown_jewel_id,
                        relationship="CONTROLS",
                        action="Full Admin Privileges",
                        is_escalation=False,
                    )
                )

        if escalations:
            for esc in escalations:
                edges.append(
                    CloudGraphEdge(
                        source=f"p_{esc.source_principal}",
                        target=admin_crown_jewel_id,
                        relationship="CAN_ESCALATE_TO",
                        action=esc.title,
                        is_escalation=True,
                    )
                )

        # 5. Calculate Critical Paths from Internet to Crown Jewels
        critical_paths = self._find_paths_to_objective(
            start_node=internet_id,
            target_node=admin_crown_jewel_id,
            nodes=nodes,
            edges=edges,
        )

        return CloudAttackGraph(
            nodes=nodes,
            edges=edges,
            critical_paths=critical_paths,
        )

    def _find_paths_to_objective(
        self,
        start_node: str,
        target_node: str,
        nodes: list[CloudGraphNode],
        edges: list[CloudGraphEdge],
    ) -> list[list[str]]:
        """Find attack paths from an entry node to the objective using BFS."""
        adj: dict[str, list[str]] = {}
        for edge in edges:
            adj.setdefault(edge.source, []).append(edge.target)

        paths: list[list[str]] = []
        queue: deque[list[str]] = deque([[start_node]])
        visited_paths: set[str] = set()

        while queue and len(paths) < 10:  # Cap at top 10 attack paths
            current_path = queue.popleft()
            curr = current_path[-1]

            if curr == target_node:
                paths.append(current_path)
                continue

            for neighbor in adj.get(curr, []):
                if neighbor not in current_path:  # Avoid cycles
                    new_path = current_path + [neighbor]
                    path_key = "->".join(new_path)
                    if path_key not in visited_paths:
                        visited_paths.add(path_key)
                        queue.append(new_path)

        return paths

    def to_graphviz_dot(self, graph: CloudAttackGraph) -> str:
        """Render attack graph in Graphviz DOT format."""
        lines = [
            "digraph CloudAttackGraph {",
            '  rankdir="LR";',
            '  node [shape="box", style="rounded,filled", fontname="Helvetica"];',
            '  edge [fontname="Helvetica", fontsize=10];',
        ]

        for n in graph.nodes:
            color = (
                "#fca5a5"
                if n.risk_level == RiskSeverity.CRITICAL
                else ("#fed7aa" if n.risk_level == RiskSeverity.HIGH else "#e2e8f0")
            )
            lines.append(f'  "{n.id}" [label="{n.label}", fillcolor="{color}"];')

        for e in graph.edges:
            style = 'color="#ef4444", penwidth=2.0' if e.is_escalation else 'color="#64748b"'
            lines.append(f'  "{e.source}" -> "{e.target}" [label="{e.relationship}", {style}];')

        lines.append("}")
        return "\n".join(lines)
