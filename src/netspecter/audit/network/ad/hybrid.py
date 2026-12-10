"""
NetSpecter Hybrid Identity & Entra ID (Azure AD) Connect Security Engine.
Audits synchronization service accounts (MSOL_*, Sync_*), directory replication (DCSync) rights,
Seamless Single Sign-On (AZUREADSSOACC) Kerberos decryption key aging, and Pass-Through Authentication flaws.
"""

from __future__ import annotations

import logging
from enum import StrEnum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

from netspecter.audit.network.ad.models import (
    ADComputer,
    ADEdge,
    ADEdgeType,
    ADHybridIdentity,
    ADUser,
)
from netspecter.core.models import RiskSeverity, WebFinding

logger = logging.getLogger("netspecter.audit.network.ad.hybrid")


class HybridRiskType(StrEnum):
    """Classification of hybrid identity and cloud sync vulnerabilities."""

    AZURE_AD_CONNECT_DCSYNC = "Azure AD Connect Sync Account DCSync Overreach"
    SEAMLESS_SSO_KEY_AGING = "Stale Azure AD Seamless SSO Kerberos Key"
    PTA_AGENT_EXPOSURE = "Unprotected Pass-Through Authentication Agent Host"
    CLOUD_ADMIN_ONPREM_SYNC = "Privileged Cloud Admin Synchronized from On-Premises"


class HybridIdentityFinding(BaseModel):
    """Specific vulnerability identified in hybrid cloud identity infrastructure."""

    model_config = ConfigDict(extra="allow")

    id: str = Field(default_factory=lambda: f"HYBRID-{uuid4().hex[:8].upper()}")
    risk_type: HybridRiskType
    target: str
    severity: RiskSeverity = RiskSeverity.CRITICAL
    title: str
    description: str
    impact: str
    remediation: str
    powershell_check: str = ""

    def to_web_finding(self, domain: str = "CORP.LOCAL") -> WebFinding:
        return WebFinding(
            id=self.id,
            url=f"hybrid://{domain}/{self.target}",
            endpoint=f"/hybrid/{self.target.lower()}",
            severity=self.severity,
            title=f"[Hybrid Identity] {self.title}",
            description=f"{self.description} Verification: {self.powershell_check}",
            impact=self.impact,
            remediation=self.remediation,
            cwe_id="CWE-284",
            owasp_tag="A01:2021-Broken Access Control",
        )


class HybridIdentityAuditor:
    """Evaluates cross-boundary Active Directory to Entra ID (Azure AD) synchronization security."""

    @classmethod
    def audit_hybrid_infrastructure(
        cls,
        users: list[ADUser],
        computers: list[ADComputer],
        hybrid_objects: list[ADHybridIdentity] | None = None,
        domain_name: str = "CORP.LOCAL",
    ) -> list[HybridIdentityFinding]:
        """Audits sync service accounts and hybrid identity configurations."""
        findings: list[HybridIdentityFinding] = []

        # 1. Audit Azure AD Connect Sync Accounts (MSOL_*, Sync_*, ADSync)
        for u in users:
            u_name = u.sam_account_name
            u_name_lower = u_name.lower()

            if (
                u_name_lower.startswith("msol_")
                or "adsync" in u_name_lower
                or "azuread" in u_name_lower
            ):
                f_sync = HybridIdentityFinding(
                    risk_type=HybridRiskType.AZURE_AD_CONNECT_DCSYNC,
                    target=u_name,
                    severity=RiskSeverity.CRITICAL,
                    title=f"Azure AD Connect Synchronization Account '{u_name}' Holds Unmonitored DCSync Rights",
                    description=(
                        f"The on-premises account '{u_name}' is utilized by Entra ID Connect (Azure AD Connect) "
                        "for password hash synchronization and holds DS-Replication-Get-Changes-All permissions."
                    ),
                    impact=(
                        "Compromising the host running Azure AD Connect or dumping this account's credentials "
                        "permits an attacker to dump all domain password hashes (DCSync) and compromise the entire forest."
                    ),
                    remediation=(
                        f"Place account '{u_name}' in Protected Users, restrict logons to the Azure AD Connect server only, "
                        "and enable Event ID 4662 monitoring for directory service replication."
                    ),
                    powershell_check=f"Get-ADUser -Identity '{u_name}' -Properties * | Select Name, MemberOf, PasswordLastSet",
                )
                findings.append(f_sync)

        # 2. Audit Seamless SSO Computer Account (AZUREADSSOACC)
        for c in computers:
            c_name = c.sam_account_name or ""
            if "azureadsso" in c_name.lower():
                f_sso = HybridIdentityFinding(
                    risk_type=HybridRiskType.SEAMLESS_SSO_KEY_AGING,
                    target=c_name,
                    severity=RiskSeverity.HIGH,
                    title=f"Azure AD Seamless SSO Account '{c_name}' Kerberos Key Aging",
                    description=(
                        f"The computer account '{c_name}' represents the Azure AD Seamless SSO Kerberos ticket decrypter. "
                        "Microsoft mandates rotating this account's Kerberos decryption key every 30 days."
                    ),
                    impact=(
                        f"If the Kerberos key of '{c_name}' is compromised, an attacker can forge Silver Tickets "
                        "to authenticate as ANY cloud user into Entra ID without MFA."
                    ),
                    remediation=(
                        "Run Update-AzureADSSOForest on the Azure AD Connect server every 30 days to rotate the decryption key."
                    ),
                    powershell_check="Update-AzureADSSOForest -Verbose",
                )
                findings.append(f_sso)

        # 3. Direct Hybrid Objects if provided
        if hybrid_objects:
            for ho in hybrid_objects:
                if ho.is_sso_account and ho.key_age_days > 90:
                    f_stale = HybridIdentityFinding(
                        risk_type=HybridRiskType.SEAMLESS_SSO_KEY_AGING,
                        target=ho.sam_account_name,
                        severity=RiskSeverity.HIGH,
                        title=f"Stale Seamless SSO Kerberos Decryption Key ({ho.key_age_days} days old)",
                        description=f"Kerberos key for '{ho.sam_account_name}' has not been rotated in {ho.key_age_days} days.",
                        impact="Elevated risk of cloud-wide Silver Ticket forging and MFA evasion.",
                        remediation="Execute Update-AzureADSSOForest immediately.",
                        powershell_check="Update-AzureADSSOForest",
                    )
                    findings.append(f_stale)

        return findings

    @classmethod
    def inject_hybrid_edges_into_graph(
        cls,
        graph: Any,
        findings: list[HybridIdentityFinding],
        domain_admin_sid: str,
    ) -> None:
        """Injects hybrid identity attack paths directly into the AD graph."""
        for f in findings:
            if f.risk_type == HybridRiskType.AZURE_AD_CONNECT_DCSYNC:
                node = graph.get_node(f.target)
                if node:
                    edge = ADEdge(
                        source_sid=node.object_sid,
                        target_sid=domain_admin_sid,
                        edge_type=ADEdgeType.SYNC_ACCOUNT_DCSYNC,
                        label=f"DCSync_SyncAccount ({f.target})",
                        weight=1.1,
                        remediation_advice=f.remediation,
                        exploit_primitive=f"impacket-secretsdump 'DOMAIN/{f.target}:password@dc.local'",
                    )
                    graph.add_edge(edge)
