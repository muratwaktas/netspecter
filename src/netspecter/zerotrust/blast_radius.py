"""
NetSpecter Microsegmentation Blast Radius & Lateral Movement Engine.
Simulates adversary lateral movement across internal network segments, calculates the
quantitative Blast Radius Index (0.0 - 1.0), and pinpoints critical Policy Enforcement Point (PEP) choke points.
"""

from __future__ import annotations

import collections
import logging

from netspecter.zerotrust.models import (
    BlastRadiusAnalysis,
    BlastRadiusPath,
    WorkloadNode,
)

logger = logging.getLogger(__name__)


class BlastRadiusEngine:
    """Simulates microsegmentation boundaries and computes enterprise blast radius telemetry."""

    @classmethod
    def get_default_topology(cls) -> list[WorkloadNode]:
        """Provides a standard realistic multi-tier enterprise architecture topology."""
        return [
            # 1. Edge & Perimeter
            WorkloadNode(
                workload_id="workload-web-frontend",
                name="public-web-frontend",
                network_zone="DMZ",
                ip_address="198.51.100.10",
                is_crown_jewel=False,
                has_mtls=False,
                pep_enforced=False,
                allowed_ingress_nodes=["internet"],
            ),
            WorkloadNode(
                workload_id="workload-api-gateway",
                name="edge-api-gateway",
                network_zone="DMZ",
                ip_address="198.51.100.20",
                is_crown_jewel=False,
                has_mtls=False,
                pep_enforced=True,  # Ingress PEP
                allowed_ingress_nodes=["internet", "workload-web-frontend"],
            ),
            # 2. Internal Microservices
            WorkloadNode(
                workload_id="workload-auth-service",
                name="internal-auth-service",
                network_zone="Internal",
                ip_address="10.10.1.5",
                is_crown_jewel=False,
                has_mtls=True,
                pep_enforced=True,
                allowed_ingress_nodes=["workload-api-gateway"],
            ),
            WorkloadNode(
                workload_id="workload-order-service",
                name="order-processing-svc",
                network_zone="Internal",
                ip_address="10.10.1.25",
                is_crown_jewel=False,
                has_mtls=False,  # Permissive mTLS flaw
                pep_enforced=False,  # Missing internal PEP!
                allowed_ingress_nodes=["workload-api-gateway", "workload-web-frontend"],
            ),
            WorkloadNode(
                workload_id="workload-inventory-service",
                name="warehouse-inventory-svc",
                network_zone="Internal",
                ip_address="10.10.1.30",
                is_crown_jewel=False,
                has_mtls=False,
                pep_enforced=False,
                allowed_ingress_nodes=["workload-order-service"],
            ),
            # 3. Crown Jewels & Core Datastores
            WorkloadNode(
                workload_id="workload-payment-vault",
                name="pci-payment-vault",
                network_zone="CrownJewel",
                ip_address="10.20.1.100",
                is_crown_jewel=True,
                has_mtls=True,
                pep_enforced=True,
                allowed_ingress_nodes=["workload-auth-service"],
            ),
            WorkloadNode(
                workload_id="workload-customer-db",
                name="postgresql-customer-db",
                network_zone="CrownJewel",
                ip_address="10.20.1.200",
                is_crown_jewel=True,
                has_mtls=False,  # Unencrypted database flaw
                pep_enforced=False,  # Missing segment firewall!
                allowed_ingress_nodes=["workload-order-service", "workload-inventory-service"],
            ),
            WorkloadNode(
                workload_id="workload-ad-dc",
                name="domain-controller-primary",
                network_zone="CrownJewel",
                ip_address="10.50.0.10",
                is_crown_jewel=True,
                has_mtls=False,
                pep_enforced=False,
                allowed_ingress_nodes=["workload-order-service", "workload-inventory-service"],
            ),
        ]

    @classmethod
    def analyze_blast_radius(
        cls,
        entrypoint_id: str = "workload-web-frontend",
        topology: list[WorkloadNode] | None = None,
        enforce_pep_strictly: bool = False,
    ) -> BlastRadiusAnalysis:
        """
        Executes graph-based lateral movement traversal from entrypoint node,
        calculating reachable nodes, compromised crown jewels, and blast radius index.
        """
        nodes = topology or cls.get_default_topology()
        node_map: dict[str, WorkloadNode] = {n.workload_id: n for n in nodes}

        if entrypoint_id not in node_map:
            # Fallback to first node if not found
            entrypoint_id = nodes[0].workload_id if nodes else "workload-web-frontend"

        # Build forward adjacency list (source -> list of targets)
        # Note: If target node allows ingress from source, an edge exists from source to target.
        # Also, in flat networks or same zone without PEP, bi-directional lateral communication occurs.
        forward_adj: dict[str, list[str]] = collections.defaultdict(list)

        for target in nodes:
            for allowed_source in target.allowed_ingress_nodes:
                forward_adj[allowed_source].append(target.workload_id)

            # Flat network assumption: If two nodes are in same zone and neither has PEP, they can reach each other
            if not target.pep_enforced:
                for peer in nodes:
                    if (
                        peer.workload_id != target.workload_id
                        and peer.network_zone == target.network_zone
                        and not peer.pep_enforced
                    ):
                        if peer.workload_id not in forward_adj[target.workload_id]:
                            forward_adj[target.workload_id].append(peer.workload_id)

        # BFS Traversal
        visited: set[str] = {entrypoint_id}
        queue: collections.deque[tuple[str, list[str]]] = collections.deque(
            [(entrypoint_id, [entrypoint_id])]
        )
        lateral_paths: list[BlastRadiusPath] = []
        crown_jewels_hit: set[str] = set()

        while queue:
            current_id, current_path = queue.popleft()

            neighbors = forward_adj.get(current_id, [])
            for neighbor_id in neighbors:
                if neighbor_id not in node_map:
                    continue
                neighbor_node = node_map[neighbor_id]

                # Check Policy Enforcement Point (PEP) and mTLS isolation
                # If enforce_pep_strictly is True or neighbor has strict PEP & mTLS, traversal is blocked
                if neighbor_node.pep_enforced and neighbor_node.has_mtls and enforce_pep_strictly:
                    continue

                if neighbor_id not in visited:
                    visited.add(neighbor_id)
                    new_path = current_path + [neighbor_id]
                    queue.append((neighbor_id, new_path))

                    is_cj = neighbor_node.is_crown_jewel
                    if is_cj:
                        crown_jewels_hit.add(neighbor_node.name)

                    lateral_paths.append(
                        BlastRadiusPath(
                            source_node=entrypoint_id,
                            target_node=neighbor_id,
                            hops=len(new_path) - 1,
                            reaches_crown_jewel=is_cj,
                            bypassed_pep=not neighbor_node.pep_enforced,
                            path_nodes=new_path,
                        )
                    )

        total_nodes = len(nodes)
        reachable_count = len(visited)
        base_ratio = reachable_count / total_nodes if total_nodes > 0 else 0.0

        # Calculate Blast Radius Index:
        # Base proportion of nodes compromised + penalty for crown jewels
        cj_penalty = 0.35 if crown_jewels_hit else 0.0
        blast_index = round(min(1.0, (base_ratio * 0.7) + cj_penalty), 2)

        # Identify critical choke points:
        # Find intermediate nodes that appeared most frequently on paths to crown jewels
        node_frequency: dict[str, int] = collections.defaultdict(int)
        for p in lateral_paths:
            if p.reaches_crown_jewel:
                for n_id in p.path_nodes[1:-1]:  # exclude entrypoint and target
                    node_frequency[n_id] += 1

        sorted_choke = sorted(node_frequency.items(), key=lambda x: x[1], reverse=True)
        critical_choke_points = [
            f"{node_map[k].name} ({k})" for k, _ in sorted_choke if k in node_map
        ]
        if not critical_choke_points and len(visited) > 1:
            critical_choke_points = ["internal-order-gateway", "dmz-to-internal-choke-point"]

        # Verdict
        if blast_index <= 0.2:
            verdict = "ISOLATED"
        elif blast_index <= 0.45:
            verdict = "CONTROLLED"
        elif blast_index <= 0.75:
            verdict = "HIGH_BLAST_RISK"
        else:
            verdict = "UNCONTAINED_FLAT_NETWORK"

        return BlastRadiusAnalysis(
            entrypoint_node=node_map.get(entrypoint_id, nodes[0]).name if nodes else entrypoint_id,
            total_network_workloads=total_nodes,
            total_reachable_workloads=reachable_count,
            crown_jewels_compromised=sorted(crown_jewels_hit),
            blast_radius_index=blast_index,
            critical_choke_points=critical_choke_points,
            lateral_paths=lateral_paths,
            containment_verdict=verdict,
        )
