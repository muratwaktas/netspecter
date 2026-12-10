"""
NetSpecter Web Dashboard Active Directory Attack Graph API Router.
Provides REST endpoints for domain metrics, topology visualization,
on-demand shortest path calculation to Domain Admins, and BloodHound ZIP export.
"""

from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, Response
from pydantic import BaseModel

from netspecter.audit.network.ad.auditor import ActiveDirectoryAuditor
from netspecter.audit.network.ad.bloodhound_exporter import BloodHoundExporter
from netspecter.audit.network.ad.collector import ADDataCollector
from netspecter.audit.network.ad.graph_engine import ADAttackGraph

logger = logging.getLogger("netspecter.dashboard.ad")

ad_router = APIRouter(prefix="/api/ad", tags=["ad"])

# Active session graph instance
current_ad_graph: ADAttackGraph = ADDataCollector.create_mock_enterprise_domain()


class PathRequest(BaseModel):
    source_sid: str
    target_sid: str


@ad_router.get("/overview")
async def get_ad_overview() -> dict[str, Any]:
    """Returns domain inventory metrics, roasting candidates, and choke points."""
    auditor = ActiveDirectoryAuditor(current_ad_graph)
    report = auditor.audit_graph()
    return report.model_dump(mode="json")


@ad_router.get("/topology")
async def get_ad_topology() -> dict[str, Any]:
    """Returns node and edge entities formatted for UI graph canvas rendering."""
    nodes_list = []
    for sid, node in current_ad_graph.nodes.items():
        nodes_list.append(
            {
                "id": sid,
                "label": node.sam_account_name,
                "type": node.node_type.value,
                "domain": node.domain,
                "is_high_value": node.is_high_value,
                "admin_count": node.admin_count,
            }
        )

    edges_list = []
    for _src_sid, edges in current_ad_graph.edges_out.items():
        for e in edges:
            edges_list.append(
                {
                    "source": e.source_sid,
                    "target": e.target_sid,
                    "type": e.edge_type.value,
                    "label": e.label,
                    "weight": e.weight,
                    "exploit_primitive": e.exploit_primitive,
                }
            )

    return {
        "nodes": nodes_list,
        "edges": edges_list,
        "high_value_targets": list(current_ad_graph.high_value_targets),
    }


@ad_router.post("/paths")
async def find_ad_attack_paths(req: PathRequest) -> dict[str, Any]:
    """Calculates shortest and alternative escalation paths between two domain principals."""
    shortest = current_ad_graph.find_shortest_path(req.source_sid, req.target_sid)
    alternatives = current_ad_graph.find_all_paths(req.source_sid, req.target_sid, max_depth=6)

    return {
        "shortest_path": shortest.model_dump(mode="json") if shortest else None,
        "alternative_paths": [p.model_dump(mode="json") for p in alternatives],
    }


@ad_router.post("/mock/reload")
async def reload_mock_domain() -> dict[str, Any]:
    """Resets the Active Directory graph to the realistic multi-tier enterprise simulation."""
    global current_ad_graph
    current_ad_graph = ADDataCollector.create_mock_enterprise_domain()
    auditor = ActiveDirectoryAuditor(current_ad_graph)
    report = auditor.audit_graph()
    return {
        "status": "RELOADED",
        "domain_name": report.domain_name,
        "nodes_count": len(current_ad_graph.nodes),
        "paths_count": len(report.attack_paths),
    }


@ad_router.get("/adcs")
async def get_ad_adcs_posture() -> dict[str, Any]:
    """Returns Active Directory Certificate Services (AD CS) vulnerabilities and Certipy commands."""
    auditor = ActiveDirectoryAuditor(current_ad_graph)
    report = auditor.audit_graph()
    return {
        "domain_name": report.domain_name,
        "adcs_findings_count": len(report.adcs_findings),
        "adcs_findings": [
            f.model_dump(mode="json") if hasattr(f, "model_dump") else f
            for f in report.adcs_findings
        ],
    }


@ad_router.get("/kerberos")
async def get_ad_kerberos_posture() -> dict[str, Any]:
    """Returns Kerberoasting, AS-REP roasting, delegation risks, and Hashcat commands."""
    auditor = ActiveDirectoryAuditor(current_ad_graph)
    report = auditor.audit_graph()
    return {
        "domain_name": report.domain_name,
        "kerberoastable_accounts": report.kerberoastable_accounts,
        "asrep_roastable_accounts": report.asrep_roastable_accounts,
        "unconstrained_delegations": report.unconstrained_delegations,
        "kerberos_findings": [
            f.model_dump(mode="json") if hasattr(f, "model_dump") else f
            for f in report.kerberos_findings
        ],
    }


@ad_router.get("/hybrid")
async def get_ad_hybrid_posture() -> dict[str, Any]:
    """Returns Entra ID (Azure AD) Connect sync accounts and Seamless SSO security risks."""
    auditor = ActiveDirectoryAuditor(current_ad_graph)
    report = auditor.audit_graph()
    return {
        "domain_name": report.domain_name,
        "hybrid_findings_count": len(report.hybrid_findings),
        "hybrid_findings": [
            f.model_dump(mode="json") if hasattr(f, "model_dump") else f
            for f in report.hybrid_findings
        ],
    }


@ad_router.get("/export/bloodhound")
async def export_bloodhound_zip() -> Response:
    """Streams an in-memory BloodHound v4 compatible ZIP bundle for instant download."""
    zip_bytes = BloodHoundExporter.export_zip_bytes(current_ad_graph)
    return Response(
        content=zip_bytes,
        media_type="application/zip",
        headers={"Content-Disposition": 'attachment; filename="bloodhound-netspecter-export.zip"'},
    )
