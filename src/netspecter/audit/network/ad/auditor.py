"""
NetSpecter Active Directory Security & Privilege Escalation Auditor.
High-level orchestrator executing comprehensive domain vulnerability analysis,
Kerberoast/AS-REP roasting detection, DACL abuse pathfinding, and choke point discovery.
"""

from __future__ import annotations

import logging

from netspecter.audit.network.ad.collector import ADDataCollector
from netspecter.audit.network.ad.graph_engine import ADAttackGraph
from netspecter.audit.network.ad.models import (
    ADAnalysisReport,
    ADComputer,
    ADGroup,
    ADUser,
)

logger = logging.getLogger("netspecter.audit.network.ad.auditor")


class ActiveDirectoryAuditor:
    """
    Enterprise-grade Active Directory penetration testing and graph auditing engine.
    Analyzes domain misconfigurations, calculates attack paths to Domain Admins,
    and isolates high-impact remediation choke points.
    """

    def __init__(self, graph: ADAttackGraph | None = None) -> None:
        self.graph = graph or ADAttackGraph()

    def audit_graph(self, starting_user_sids: list[str] | None = None) -> ADAnalysisReport:
        """
        Executes complete attack path discovery and risk assessment over loaded domain graph.
        """
        domain_name = "UNKNOWN"
        domain_sid = "UNKNOWN"

        total_users = 0
        total_groups = 0
        total_computers = 0
        kerberoastable: list[str] = []
        asrep_roastable: list[str] = []
        unconstrained_delegations: list[str] = []

        # 1. Audit node security properties
        for sid, node in self.graph.nodes.items():
            if node.domain and domain_name == "UNKNOWN":
                domain_name = node.domain

            if isinstance(node, ADUser):
                total_users += 1
                if node.is_kerberoastable or node.service_principal_names:
                    kerberoastable.append(node.sam_account_name)
                if node.is_asrep_roastable or node.dont_req_preauth:
                    asrep_roastable.append(node.sam_account_name)
                if node.unconstrained_delegation:
                    unconstrained_delegations.append(node.sam_account_name)

            elif isinstance(node, ADGroup):
                total_groups += 1

            elif isinstance(node, ADComputer):
                total_computers += 1
                if node.unconstrained_delegation:
                    unconstrained_delegations.append(node.sam_account_name)

            elif node.node_type.value == "Domain":
                domain_sid = sid
                domain_name = node.domain or node.sam_account_name

        # 2. Determine source principals for attack path search
        owned_sids: list[str] = []
        if starting_user_sids:
            owned_sids = starting_user_sids
        else:
            # By default, analyze paths starting from all standard users (non-HVT)
            for sid, node in self.graph.nodes.items():
                if isinstance(node, ADUser) and not node.is_high_value and node.admin_count == 0:
                    owned_sids.append(sid)

        # 3. Compute multi-hop attack paths to High-Value Targets
        attack_paths = self.graph.find_all_attack_paths(owned_sids=owned_sids, max_depth=6)

        # 4. Identify structural choke points
        choke_points = self.graph.calculate_choke_points(attack_paths)

        # 5. Count weak DACL edges
        weak_dacl_count = sum(
            len(edges)
            for edges in self.graph.edges_out.values()
            if any(
                e.edge_type.value
                in ("GenericAll", "GenericWrite", "WriteDacl", "WriteOwner", "ForceChangePassword")
                for e in edges
            )
        )

        return ADAnalysisReport(
            domain_name=domain_name,
            domain_sid=domain_sid,
            total_users=total_users,
            total_groups=total_groups,
            total_computers=total_computers,
            high_value_targets_count=len(self.graph.high_value_targets),
            kerberoastable_accounts=kerberoastable,
            asrep_roastable_accounts=asrep_roastable,
            unconstrained_delegations=unconstrained_delegations,
            weak_dacl_count=weak_dacl_count,
            attack_paths=attack_paths,
            choke_points=choke_points,
        )

    @classmethod
    def audit_mock_domain(cls) -> tuple[ADAttackGraph, ADAnalysisReport]:
        """Runs full audit workflow against the realistic mock enterprise domain."""
        graph = ADDataCollector.create_mock_enterprise_domain()
        auditor = cls(graph)
        report = auditor.audit_graph()
        return graph, report
