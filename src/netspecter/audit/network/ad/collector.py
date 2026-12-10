"""
NetSpecter Active Directory Ingestion & Telemetry Collector.
Collects domain topology, accounts, groups, computers, and security descriptors
from live LDAP services, BloodHound/SharpHound JSON datasets, or synthetic mock environments.
"""

from __future__ import annotations

import json
import logging
import zipfile
from pathlib import Path
from typing import Any

from netspecter.audit.network.ad.graph_engine import ADAttackGraph
from netspecter.audit.network.ad.models import (
    ADCertAuthority,
    ADCertTemplate,
    ADComputer,
    ADDomain,
    ADEdge,
    ADEdgeType,
    ADGroup,
    ADHybridIdentity,
    ADUser,
    UACFlags,
)

logger = logging.getLogger("netspecter.audit.network.ad.collector")


class ADDataCollector:
    """Orchestrates Active Directory data collection and graph population."""

    @classmethod
    def populate_from_sharphound_data(cls, data_dict: dict[str, Any], graph: ADAttackGraph) -> None:
        """
        Parses BloodHound v4/v5 JSON structure (from users.json, groups.json, etc.).
        Extracts entities and ACE relationships.
        """
        data_list = data_dict.get("data", [])
        meta_type = data_dict.get("meta", {}).get("type", "").lower()

        for item in data_list:
            props = item.get("Properties", {})
            object_sid = item.get("ObjectIdentifier") or props.get("objectsid")
            if not object_sid:
                continue

            sam_name = props.get("name") or props.get("samaccountname") or object_sid
            dist_name = props.get("distinguishedname") or f"CN={sam_name},DC=local"
            domain = props.get("domain", "CORP.LOCAL")
            admin_count = 1 if props.get("admincount") else 0

            # 1. Determine entity type and create node
            if (
                meta_type == "users"
                or "user" in item.get("Properties", {}).get("objectclass", "").lower()
            ):
                user_obj = ADUser(
                    object_sid=object_sid,
                    sam_account_name=sam_name,
                    distinguished_name=dist_name,
                    domain=domain,
                    admin_count=admin_count,
                    service_principal_names=props.get("serviceprincipalnames", []) or [],
                    is_kerberoastable=bool(props.get("hasspn")),
                    dont_req_preauth=bool(props.get("dontreqpreauth")),
                    is_asrep_roastable=bool(props.get("dontreqpreauth")),
                    unconstrained_delegation=bool(props.get("unconstraineddelegation")),
                )
                graph.add_node(user_obj)

            elif (
                meta_type == "groups"
                or "group" in item.get("Properties", {}).get("objectclass", "").lower()
            ):
                members = [
                    m.get("ObjectIdentifier")
                    for m in item.get("Members", [])
                    if m.get("ObjectIdentifier")
                ]
                group_obj = ADGroup(
                    object_sid=object_sid,
                    sam_account_name=sam_name,
                    distinguished_name=dist_name,
                    domain=domain,
                    admin_count=admin_count,
                    members=members,
                    is_domain_admins="domain admins" in sam_name.lower(),
                    is_enterprise_admins="enterprise admins" in sam_name.lower(),
                )
                graph.add_node(group_obj)

            elif (
                meta_type == "computers"
                or "computer" in item.get("Properties", {}).get("objectclass", "").lower()
            ):
                comp_obj = ADComputer(
                    object_sid=object_sid,
                    sam_account_name=sam_name,
                    distinguished_name=dist_name,
                    domain=domain,
                    admin_count=admin_count,
                    dns_host_name=props.get("dnshostname"),
                    operating_system=props.get("operatingsystem"),
                    unconstrained_delegation=bool(props.get("unconstraineddelegation")),
                    laps_enabled=bool(props.get("haslaps")),
                )
                graph.add_node(comp_obj)

            # 2. Extract BloodHound Aces
            aces = item.get("Aces", [])
            for ace in aces:
                src_sid = ace.get("PrincipalSID")
                right_name = ace.get("RightName", "")
                if not src_sid or not right_name:
                    continue

                edge_type = cls._map_bloodhound_right(right_name)
                if edge_type:
                    graph.add_edge(
                        ADEdge(
                            source_sid=src_sid,
                            target_sid=object_sid,
                            edge_type=edge_type,
                            label=edge_type.value,
                            is_inherited=ace.get("IsInherited", False),
                            exploit_primitive=f"BloodHound ACE: {right_name}",
                        )
                    )

        # Build group membership edges
        graph.build_group_membership_edges()

    @staticmethod
    def _map_bloodhound_right(right_name: str) -> ADEdgeType | None:
        """Maps BloodHound right string to ADEdgeType enum."""
        rn = right_name.lower().replace("-", "").replace("_", "")
        if "genericall" in rn:
            return ADEdgeType.GENERIC_ALL
        elif "genericwrite" in rn:
            return ADEdgeType.GENERIC_WRITE
        elif "writedacl" in rn:
            return ADEdgeType.WRITE_DACL
        elif "writeowner" in rn:
            return ADEdgeType.WRITE_OWNER
        elif "own" in rn:
            return ADEdgeType.OWNER
        elif "forcechangepassword" in rn:
            return ADEdgeType.FORCE_CHANGE_PASSWORD
        elif "addmember" in rn or "self" in rn:
            return ADEdgeType.SELF_ADD_MEMBER
        elif "dcsync" in rn or "getchanges" in rn:
            return ADEdgeType.DCSYNC
        elif "admin" in rn:
            return ADEdgeType.ADMIN_TO
        return None

    @classmethod
    def ingest_sharphound_zip(cls, zip_path: Path | str, graph: ADAttackGraph) -> int:
        """Unpacks and ingests a BloodHound / SharpHound output ZIP archive."""
        zp = Path(zip_path)
        if not zp.is_file():
            raise FileNotFoundError(f"SharpHound archive not found: {zp}")

        count = 0
        with zipfile.ZipFile(zp, "r") as z:
            for filename in z.namelist():
                if filename.lower().endswith(".json"):
                    with z.open(filename) as f:
                        data = json.load(f)
                        cls.populate_from_sharphound_data(data, graph)
                        count += 1
        return count

    @classmethod
    def create_mock_enterprise_domain(cls) -> ADAttackGraph:
        """
        Constructs a realistic enterprise Active Directory simulation ('NORTHWIND.CORP')
        containing classic misconfigurations and privilege escalation vectors:
        - Kerberoastable SQL service account
        - AS-REP Roastable backup account (DONT_REQ_PREAUTH)
        - Chained DACL escalation path: Intern -> Helpdesk -> Tier-1 Admin -> Domain Admins -> DCSync
        """
        graph = ADAttackGraph()
        domain_sid = "S-1-5-21-3928172918-1829301928-827361928"
        domain_name = "NORTHWIND.CORP"

        # 1. Domain Node
        dom = ADDomain(
            object_sid=domain_sid,
            sam_account_name="NORTHWIND",
            distinguished_name="DC=northwind,DC=corp",
            domain=domain_name,
            functional_level="Windows Server 2019",
        )
        graph.add_node(dom)

        # 2. Groups
        da_sid = f"{domain_sid}-512"
        da_group = ADGroup(
            object_sid=da_sid,
            sam_account_name="Domain Admins",
            distinguished_name="CN=Domain Admins,CN=Users,DC=northwind,DC=corp",
            domain=domain_name,
            admin_count=1,
            is_high_value=True,
            is_domain_admins=True,
        )
        graph.add_node(da_group)

        tier1_sid = f"{domain_sid}-1102"
        tier1_group = ADGroup(
            object_sid=tier1_sid,
            sam_account_name="Tier1-Admins",
            distinguished_name="CN=Tier1-Admins,OU=IT,DC=northwind,DC=corp",
            domain=domain_name,
            admin_count=1,
            is_high_value=False,
        )
        graph.add_node(tier1_group)

        helpdesk_sid = f"{domain_sid}-1103"
        helpdesk_group = ADGroup(
            object_sid=helpdesk_sid,
            sam_account_name="Helpdesk-Operators",
            distinguished_name="CN=Helpdesk-Operators,OU=IT,DC=northwind,DC=corp",
            domain=domain_name,
            admin_count=0,
            is_high_value=False,
        )
        graph.add_node(helpdesk_group)

        finance_sid = f"{domain_sid}-1104"
        finance_group = ADGroup(
            object_sid=finance_sid,
            sam_account_name="Finance-Staff",
            distinguished_name="CN=Finance-Staff,OU=Finance,DC=northwind,DC=corp",
            domain=domain_name,
            admin_count=0,
        )
        graph.add_node(finance_group)

        domain_users_sid = f"{domain_sid}-513"
        domain_users_group = ADGroup(
            object_sid=domain_users_sid,
            sam_account_name="Domain Users",
            distinguished_name="CN=Domain Users,CN=Users,DC=northwind,DC=corp",
            domain=domain_name,
            admin_count=0,
            is_high_value=False,
        )
        graph.add_node(domain_users_group)

        # 3. Users
        # 3a. Compromised Intern (Starting Point)
        intern_sid = f"{domain_sid}-1201"
        intern_user = ADUser(
            object_sid=intern_sid,
            sam_account_name="ali.intern",
            distinguished_name="CN=Ali Intern,OU=Interns,DC=northwind,DC=corp",
            domain=domain_name,
            member_of=[finance_sid, domain_users_sid],
        )
        graph.add_node(intern_user)

        # 3b. Helpdesk Lead
        hd_user_sid = f"{domain_sid}-1202"
        hd_user = ADUser(
            object_sid=hd_user_sid,
            sam_account_name="berk.helpdesk",
            distinguished_name="CN=Berk Helpdesk,OU=IT,DC=northwind,DC=corp",
            domain=domain_name,
            member_of=[helpdesk_sid],
        )
        graph.add_node(hd_user)

        # 3c. Tier-1 Admin User
        t1_user_sid = f"{domain_sid}-1203"
        t1_user = ADUser(
            object_sid=t1_user_sid,
            sam_account_name="can.tier1",
            distinguished_name="CN=Can Tier1,OU=IT,DC=northwind,DC=corp",
            domain=domain_name,
            admin_count=1,
            member_of=[tier1_sid],
        )
        graph.add_node(t1_user)

        # 3d. Domain Administrator
        da_user_sid = f"{domain_sid}-500"
        da_user = ADUser(
            object_sid=da_user_sid,
            sam_account_name="Administrator",
            distinguished_name="CN=Administrator,CN=Users,DC=northwind,DC=corp",
            domain=domain_name,
            admin_count=1,
            is_high_value=True,
            member_of=[da_sid],
        )
        graph.add_node(da_user)

        # 3e. Kerberoastable SQL Service
        sql_svc_sid = f"{domain_sid}-1205"
        sql_user = ADUser(
            object_sid=sql_svc_sid,
            sam_account_name="svc_mssql",
            distinguished_name="CN=SQL Service,OU=Services,DC=northwind,DC=corp",
            domain=domain_name,
            service_principal_names=[
                "MSSQLSvc/sql01.northwind.corp:1433",
                "MSSQLSvc/sql01.northwind.corp",
            ],
            is_kerberoastable=True,
        )
        graph.add_node(sql_user)

        # 3f. AS-REP Roastable Backup Service
        backup_svc_sid = f"{domain_sid}-1206"
        backup_user = ADUser(
            object_sid=backup_svc_sid,
            sam_account_name="svc_veeam_backup",
            distinguished_name="CN=Veeam Backup,OU=Services,DC=northwind,DC=corp",
            domain=domain_name,
            user_account_control=512 | UACFlags.DONT_REQ_PREAUTH.value,
            dont_req_preauth=True,
            is_asrep_roastable=True,
        )
        graph.add_node(backup_user)

        # 3g. krbtgt
        krbtgt_sid = f"{domain_sid}-502"
        krbtgt_user = ADUser(
            object_sid=krbtgt_sid,
            sam_account_name="krbtgt",
            distinguished_name="CN=krbtgt,CN=Users,DC=northwind,DC=corp",
            domain=domain_name,
            is_high_value=True,
        )
        graph.add_node(krbtgt_user)

        # 4. Domain Controller Computer
        dc_comp_sid = f"{domain_sid}-1001"
        dc_comp = ADComputer(
            object_sid=dc_comp_sid,
            sam_account_name="DC01$",
            distinguished_name="CN=DC01,OU=Domain Controllers,DC=northwind,DC=corp",
            domain=domain_name,
            dns_host_name="dc01.northwind.corp",
            operating_system="Windows Server 2022 Standard",
            is_domain_controller=True,
            is_high_value=True,
            unconstrained_delegation=True,
        )
        graph.add_node(dc_comp)

        # 5. Build Membership Edges
        graph.build_group_membership_edges()

        # 6. Inject Realistic Vulnerable DACLs / Abuse Edges:
        # Step 1: ali.intern has GenericWrite on berk.helpdesk (e.g. delegated manager or improper scriptPath write)
        graph.add_edge(
            ADEdge(
                source_sid=intern_sid,
                target_sid=hd_user_sid,
                edge_type=ADEdgeType.GENERIC_WRITE,
                label="GenericWrite",
                weight=1.5,
                exploit_primitive="ali.intern can overwrite berk.helpdesk's login script or telephoneNumber to trigger code exec.",
            )
        )

        # Step 2: Helpdesk-Operators group has ForceChangePassword right on can.tier1
        graph.add_edge(
            ADEdge(
                source_sid=helpdesk_sid,
                target_sid=t1_user_sid,
                edge_type=ADEdgeType.FORCE_CHANGE_PASSWORD,
                label="ForceChangePassword",
                weight=1.1,
                exploit_primitive="Helpdesk-Operators can reset can.tier1's password without knowing old password.",
            )
        )

        # Step 3: Tier1-Admins group has WriteDacl over Domain Admins
        graph.add_edge(
            ADEdge(
                source_sid=tier1_sid,
                target_sid=da_sid,
                edge_type=ADEdgeType.WRITE_DACL,
                label="WriteDacl",
                weight=1.0,
                exploit_primitive="Tier1-Admins can modify the DACL of Domain Admins to grant itself FullControl.",
            )
        )

        # Step 4: Domain Admins has DCSync (Get-Changes + Get-Changes-All) over the Domain Object
        graph.add_edge(
            ADEdge(
                source_sid=da_sid,
                target_sid=domain_sid,
                edge_type=ADEdgeType.DCSYNC,
                label="DCSync",
                weight=0.5,
                exploit_primitive="Domain Admins can replicate all directory secrets (krbtgt NTLM hash) via DRSUAPI RPC.",
            )
        )

        # 7. Enterprise AD CS Infrastructure (ESC1 & ESC8)
        ca_sid = f"{domain_sid}-1301"
        ca_obj = ADCertAuthority(
            object_sid=ca_sid,
            sam_account_name="NORTHWIND-CA01",
            distinguished_name="CN=NORTHWIND-CA01,CN=Enrollment Services,CN=Public Key Services,DC=northwind,DC=corp",
            domain=domain_name,
            ca_name="NORTHWIND-ENTERPRISE-CA",
            dns_host_name="ca01.northwind.corp",
            published_templates=["ESC1-SubnetAuth", "ESC2-GeneralUse", "DomainController"],
            web_enrollment_url="http://ca01.northwind.corp/certsrv/certfnsh.asp",
            web_enrollment_http=True,
            has_san_flag_enabled=False,
        )
        graph.add_node(ca_obj)

        esc1_tpl_sid = f"{domain_sid}-1302"
        esc1_tpl = ADCertTemplate(
            object_sid=esc1_tpl_sid,
            sam_account_name="ESC1-SubnetAuth",
            distinguished_name="CN=ESC1-SubnetAuth,CN=Certificate Templates,CN=Public Key Services,DC=northwind,DC=corp",
            domain=domain_name,
            client_authentication=True,
            enrollee_supplies_subject=True,
            ekus=["1.3.6.1.5.5.7.3.2"],
            enrollment_sids=[domain_users_sid],
            authorized_signatures_required=0,
        )
        graph.add_node(esc1_tpl)

        # 8. Hybrid Identity / Entra ID Connect Infrastructure
        sync_user_sid = f"{domain_sid}-1303"
        sync_user = ADUser(
            object_sid=sync_user_sid,
            sam_account_name="MSOL_a1b2c3d4e5f6",
            distinguished_name="CN=MSOL_a1b2c3d4e5f6,OU=Sync,DC=northwind,DC=corp",
            domain=domain_name,
            admin_count=1,
        )
        graph.add_node(sync_user)

        sso_comp_sid = f"{domain_sid}-1304"
        sso_comp = ADComputer(
            object_sid=sso_comp_sid,
            sam_account_name="AZUREADSSOACC$",
            distinguished_name="CN=AZUREADSSOACC,CN=Computers,DC=northwind,DC=corp",
            domain=domain_name,
        )
        graph.add_node(sso_comp)

        hybrid_node = ADHybridIdentity(
            object_sid=f"{domain_sid}-1305",
            sam_account_name="EntraIDConnectSync",
            distinguished_name="CN=EntraIDConnectSync,OU=Sync,DC=northwind,DC=corp",
            domain=domain_name,
            sync_type="Azure AD Connect",
            has_dcsync_rights=True,
            key_age_days=180,
        )
        graph.add_node(hybrid_node)

        return graph
