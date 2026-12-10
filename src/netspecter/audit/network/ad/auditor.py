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
    ADCertAuthority,
    ADCertTemplate,
    ADComputer,
    ADGroup,
    ADHybridIdentity,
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

        all_users: list[ADUser] = []
        all_computers: list[ADComputer] = []
        all_templates: list[ADCertTemplate] = []
        all_cas: list[ADCertAuthority] = []
        all_hybrid: list[ADHybridIdentity] = []

        # 1. Audit node security properties
        for sid, node in self.graph.nodes.items():
            if node.domain and domain_name == "UNKNOWN":
                domain_name = node.domain

            if isinstance(node, ADUser):
                total_users += 1
                all_users.append(node)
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
                all_computers.append(node)
                if node.unconstrained_delegation:
                    unconstrained_delegations.append(node.sam_account_name)

            elif node.node_type.value == "Domain":
                domain_sid = sid
                domain_name = node.domain or node.sam_account_name

            elif isinstance(node, ADCertTemplate):
                all_templates.append(node)

            elif isinstance(node, ADCertAuthority):
                all_cas.append(node)

            elif isinstance(node, ADHybridIdentity):
                all_hybrid.append(node)

        # 2. AD CS (Active Directory Certificate Services) Audit
        from netspecter.audit.network.ad.adcs import ADCSAuditor

        adcs_findings = ADCSAuditor.audit_environment(all_templates, all_cas, domain_name)

        # 3. Kerberos Deep Protocol & Roasting Audit
        from netspecter.audit.network.ad.kerberos import KerberosAuditor

        kerb_res = KerberosAuditor.audit_domain(all_users, all_computers, domain_name)
        kerberos_findings = (
            list(kerb_res.get("kerberoast", []))
            + list(kerb_res.get("asrep", []))
            + list(kerb_res.get("delegation", []))
        )

        # 4. Hybrid Identity / Entra ID Connect Audit
        from netspecter.audit.network.ad.hybrid import HybridIdentityAuditor

        hybrid_findings = HybridIdentityAuditor.audit_hybrid_infrastructure(
            all_users, all_computers, all_hybrid, domain_name
        )

        # 5. Inject Offensive Edges into Graph
        da_sid = next(
            (
                sid
                for sid, node in self.graph.nodes.items()
                if isinstance(node, ADGroup) and node.is_domain_admins
            ),
            f"{domain_sid}-512",
        )
        du_sid = next(
            (
                sid
                for sid, node in self.graph.nodes.items()
                if "domain users" in node.sam_account_name.lower()
            ),
            f"{domain_sid}-513",
        )

        ADCSAuditor.inject_adcs_edges_into_graph(self.graph, adcs_findings, da_sid, du_sid)
        KerberosAuditor.inject_kerberos_edges_into_graph(self.graph, kerb_res, du_sid, da_sid)
        HybridIdentityAuditor.inject_hybrid_edges_into_graph(self.graph, hybrid_findings, da_sid)

        # 6. Determine source principals for attack path search
        owned_sids: list[str] = []
        if starting_user_sids:
            owned_sids = starting_user_sids
        else:
            # By default, analyze paths starting from all standard users (non-HVT)
            for sid, node in self.graph.nodes.items():
                if isinstance(node, ADUser) and not node.is_high_value and node.admin_count == 0:
                    owned_sids.append(sid)

        # 7. Compute multi-hop attack paths to High-Value Targets
        attack_paths = self.graph.find_all_attack_paths(owned_sids=owned_sids, max_depth=6)

        # 8. Identify structural choke points
        choke_points = self.graph.calculate_choke_points(attack_paths)

        # 9. Count weak DACL edges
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
            adcs_findings=adcs_findings,
            kerberos_findings=kerberos_findings,
            hybrid_findings=hybrid_findings,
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
