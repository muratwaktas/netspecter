"""
Unit tests for NetSpecter Active Directory Attack Graph & DACL Subsystem
(netspecter.audit.network.ad).
Validates binary SID parser, DACL abuse extraction, Dijkstra attack pathfinding,
choke point calculation, and BloodHound v4 JSON/ZIP export.
"""

from __future__ import annotations

import struct
from pathlib import Path

from netspecter.audit.network.ad.auditor import ActiveDirectoryAuditor
from netspecter.audit.network.ad.bloodhound_exporter import BloodHoundExporter
from netspecter.audit.network.ad.dacl_parser import DaclParser, SidParser
from netspecter.audit.network.ad.graph_engine import ADAttackGraph
from netspecter.audit.network.ad.models import (
    ADEdge,
    ADEdgeType,
    ADGroup,
    ADSecurityDescriptor,
    ADUser,
    StandardAccessRights,
)


def test_sid_parser_binary():
    """Verify low-level binary Windows SID parsing into standard string representation."""
    # S-1-5-21-1000-2000-3000-500
    sub_authorities = [21, 1000, 2000, 3000, 500]
    id_auth = 5  # SECURITY_NT_AUTHORITY
    id_auth_bytes = id_auth.to_bytes(6, byteorder="big")

    packed = bytes([1, len(sub_authorities)]) + id_auth_bytes
    for sa in sub_authorities:
        packed += struct.unpack("<I", struct.pack("<I", sa))[0].to_bytes(4, byteorder="little")

    sid_str, consumed = SidParser.parse_binary_sid(packed, 0)
    assert sid_str == "S-1-5-21-1000-2000-3000-500"
    assert consumed == len(packed)


def test_dacl_abuse_edges_extraction():
    """Verify translation of security descriptor ACEs into offensive graph edges."""
    target_sid = "S-1-5-21-100-200-300-1001"
    attacker_sid = "S-1-5-21-100-200-300-1002"

    sec_desc = ADSecurityDescriptor(
        owner_sid="S-1-5-21-100-200-300-500",
        dacl_present=True,
        aces=[],
    )

    # 1. Owner privilege edge
    edges = DaclParser.extract_abuse_edges(target_sid, sec_desc, target_type="User")
    assert any(
        e.edge_type == ADEdgeType.OWNER and e.source_sid == "S-1-5-21-100-200-300-500"
        for e in edges
    )

    # 2. WriteDacl ACE
    from netspecter.audit.network.ad.models import ADACE, AceType

    ace_write_dac = ADACE(
        ace_type=AceType.ACCESS_ALLOWED,
        principal_sid=attacker_sid,
        mask=StandardAccessRights.WRITE_DAC.value,
    )
    sec_desc.aces.append(ace_write_dac)

    edges = DaclParser.extract_abuse_edges(target_sid, sec_desc, target_type="User")
    assert any(e.edge_type == ADEdgeType.WRITE_DACL and e.source_sid == attacker_sid for e in edges)


def test_attack_graph_shortest_path_dijkstra():
    """Verify Dijkstra algorithm calculates easiest escalation path across multi-tier accounts."""
    graph = ADAttackGraph()

    u_intern = ADUser(
        object_sid="S-1-5-21-1-1",
        sam_account_name="intern",
        distinguished_name="CN=Intern,DC=local",
        domain="LOCAL",
    )
    u_helpdesk = ADUser(
        object_sid="S-1-5-21-1-2",
        sam_account_name="helpdesk",
        distinguished_name="CN=Helpdesk,DC=local",
        domain="LOCAL",
    )
    g_tier1 = ADGroup(
        object_sid="S-1-5-21-1-3",
        sam_account_name="Tier1",
        distinguished_name="CN=Tier1,DC=local",
        domain="LOCAL",
    )
    g_da = ADGroup(
        object_sid="S-1-5-21-1-512",
        sam_account_name="Domain Admins",
        distinguished_name="CN=Domain Admins,DC=local",
        domain="LOCAL",
        is_high_value=True,
    )

    graph.add_node(u_intern)
    graph.add_node(u_helpdesk)
    graph.add_node(g_tier1)
    graph.add_node(g_da)

    # Edges: intern -> GenericWrite -> helpdesk -> MemberOf -> Tier1 -> WriteDacl -> Domain Admins
    graph.add_edge(
        ADEdge(
            source_sid=u_intern.object_sid,
            target_sid=u_helpdesk.object_sid,
            edge_type=ADEdgeType.GENERIC_WRITE,
            label="GenericWrite",
            weight=1.5,
        )
    )
    graph.add_edge(
        ADEdge(
            source_sid=u_helpdesk.object_sid,
            target_sid=g_tier1.object_sid,
            edge_type=ADEdgeType.MEMBER_OF,
            label="MemberOf",
            weight=0.1,
        )
    )
    graph.add_edge(
        ADEdge(
            source_sid=g_tier1.object_sid,
            target_sid=g_da.object_sid,
            edge_type=ADEdgeType.WRITE_DACL,
            label="WriteDacl",
            weight=1.0,
        )
    )

    path = graph.find_shortest_path(u_intern.object_sid, g_da.object_sid)
    assert path is not None
    assert path.hop_count == 3
    assert path.source_name == "intern"
    assert path.target_name == "Domain Admins"
    assert path.steps[0].edge_type == ADEdgeType.GENERIC_WRITE
    assert path.steps[1].edge_type == ADEdgeType.MEMBER_OF
    assert path.steps[2].edge_type == ADEdgeType.WRITE_DACL


def test_mock_enterprise_domain_audit_and_choke_points(tmp_path: Path):
    """Verify complete enterprise mock domain audit, choke point discovery, and BloodHound export."""
    graph, report = ActiveDirectoryAuditor.audit_mock_domain()

    assert report.domain_name == "NORTHWIND.CORP"
    assert report.total_users >= 5
    assert "svc_mssql" in report.kerberoastable_accounts
    assert "svc_veeam_backup" in report.asrep_roastable_accounts
    assert len(report.attack_paths) > 0

    # Ensure choke points were detected and ranked
    assert len(report.choke_points) > 0
    top_cp = report.choke_points[0]
    assert top_cp.node_name == "Helpdesk-Operators"
    assert top_cp.paths_intersected > 0

    # Test BloodHound ZIP export
    zip_target = tmp_path / "bloodhound_test.zip"
    out_file = BloodHoundExporter.save_zip(graph, zip_target)
    assert out_file.is_file()
    assert out_file.stat().st_size > 500

    # Test individual export dictionaries
    datasets = BloodHoundExporter.export_all(graph)
    assert "users" in datasets
    assert "groups" in datasets
    assert "computers" in datasets
    assert "domains" in datasets
    assert datasets["users"]["meta"]["count"] == report.total_users
