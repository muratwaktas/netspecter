"""
NetSpecter BloodHound v4 & BloodHound CE Compatibility Exporter.
Serializes NetSpecter's Active Directory attack graph into official
BloodHound-compliant JSON format files (users.json, groups.json, computers.json, domains.json)
and creates ready-to-import ZIP archives for Neo4j and BloodHound GUI.
"""

from __future__ import annotations

import json
import logging
import zipfile
from io import BytesIO
from pathlib import Path
from typing import Any

from netspecter.audit.network.ad.graph_engine import ADAttackGraph
from netspecter.audit.network.ad.models import (
    ADComputer,
    ADDomain,
    ADGroup,
    ADUser,
)

logger = logging.getLogger("netspecter.audit.network.ad.bloodhound")


class BloodHoundExporter:
    """Serializes ADAttackGraph into official BloodHound v4 JSON and ZIP containers."""

    @classmethod
    def export_all(cls, graph: ADAttackGraph) -> dict[str, dict[str, Any]]:
        """
        Generates individual BloodHound v4 JSON datasets.
        Returns: {"users": {...}, "groups": {...}, "computers": {...}, "domains": {...}}
        """
        users_data: list[dict[str, Any]] = []
        groups_data: list[dict[str, Any]] = []
        computers_data: list[dict[str, Any]] = []
        domains_data: list[dict[str, Any]] = []

        for sid, node in graph.nodes.items():
            # Collect incoming ACEs for this target
            aces_list = []
            for edge in graph.edges_in.get(sid, []):
                src_node = graph.nodes.get(edge.source_sid)
                principal_type = src_node.node_type.value if src_node else "Base"
                aces_list.append(
                    {
                        "PrincipalSID": edge.source_sid,
                        "PrincipalType": principal_type,
                        "RightName": edge.label,
                        "IsInherited": edge.is_inherited,
                    }
                )

            if isinstance(node, ADUser):
                users_data.append(
                    {
                        "ObjectIdentifier": sid,
                        "Properties": {
                            "domain": node.domain.upper(),
                            "name": f"{node.sam_account_name.upper()}@{node.domain.upper()}",
                            "distinguishedname": node.distinguished_name,
                            "admincount": node.admin_count > 0,
                            "enabled": True,
                            "hasspn": node.is_kerberoastable,
                            "dontreqpreauth": node.dont_req_preauth,
                            "unconstraineddelegation": node.unconstrained_delegation,
                            "highvalue": node.is_high_value,
                            "serviceprincipalnames": node.service_principal_names,
                        },
                        "Aces": aces_list,
                        "HasLAPS": False,
                    }
                )

            elif isinstance(node, ADGroup):
                members_list = []
                for edge in graph.edges_in.get(sid, []):
                    if edge.label == "MemberOf":
                        m_node = graph.nodes.get(edge.source_sid)
                        m_type = m_node.node_type.value if m_node else "Base"
                        members_list.append(
                            {
                                "ObjectIdentifier": edge.source_sid,
                                "ObjectType": m_type,
                            }
                        )

                groups_data.append(
                    {
                        "ObjectIdentifier": sid,
                        "Properties": {
                            "domain": node.domain.upper(),
                            "name": f"{node.sam_account_name.upper()}@{node.domain.upper()}",
                            "distinguishedname": node.distinguished_name,
                            "admincount": node.admin_count > 0,
                            "highvalue": node.is_high_value,
                        },
                        "Members": members_list,
                        "Aces": aces_list,
                    }
                )

            elif isinstance(node, ADComputer):
                computers_data.append(
                    {
                        "ObjectIdentifier": sid,
                        "Properties": {
                            "domain": node.domain.upper(),
                            "name": f"{node.sam_account_name.upper()}@{node.domain.upper()}",
                            "distinguishedname": node.distinguished_name,
                            "dnshostname": node.dns_host_name,
                            "operatingsystem": node.operating_system,
                            "enabled": True,
                            "unconstraineddelegation": node.unconstrained_delegation,
                            "haslaps": node.laps_enabled,
                            "highvalue": node.is_high_value,
                        },
                        "Aces": aces_list,
                    }
                )

            elif isinstance(node, ADDomain):
                domains_data.append(
                    {
                        "ObjectIdentifier": sid,
                        "Properties": {
                            "name": node.domain.upper(),
                            "distinguishedname": node.distinguished_name,
                            "functionallevel": node.functional_level,
                            "highvalue": True,
                        },
                        "Aces": aces_list,
                    }
                )

        return {
            "users": {
                "meta": {"methods": 0, "type": "users", "count": len(users_data), "version": 4},
                "data": users_data,
            },
            "groups": {
                "meta": {"methods": 0, "type": "groups", "count": len(groups_data), "version": 4},
                "data": groups_data,
            },
            "computers": {
                "meta": {
                    "methods": 0,
                    "type": "computers",
                    "count": len(computers_data),
                    "version": 4,
                },
                "data": computers_data,
            },
            "domains": {
                "meta": {"methods": 0, "type": "domains", "count": len(domains_data), "version": 4},
                "data": domains_data,
            },
        }

    @classmethod
    def export_zip_bytes(cls, graph: ADAttackGraph) -> bytes:
        """Packages all datasets into a single in-memory ZIP archive for download."""
        all_data = cls.export_all(graph)
        buf = BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            for category, data in all_data.items():
                z.writestr(f"{category}.json", json.dumps(data, indent=2))
        return buf.getvalue()

    @classmethod
    def save_zip(cls, graph: ADAttackGraph, output_path: Path | str) -> Path:
        """Saves BloodHound ZIP bundle directly to disk."""
        data_bytes = cls.export_zip_bytes(graph)
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(data_bytes)
        return out
