"""
NetSpecter Kerberos Threat & Ticket Abuse Engine.
Audits Kerberoasting (RC4 vs AES SPNs), AS-REP Roasting (DONT_REQ_PREAUTH),
Unconstrained Delegation, Constrained Protocol Transition (S4U2Self/S4U2Proxy),
and synthesizes Hashcat offline cracking and Impacket exploitation commands.
"""

from __future__ import annotations

import logging
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

from netspecter.audit.network.ad.models import (
    ADComputer,
    ADEdge,
    ADEdgeType,
    ADUser,
)
from netspecter.core.models import RiskSeverity, WebFinding

logger = logging.getLogger("netspecter.audit.network.ad.kerberos")


class KerberoastFinding(BaseModel):
    """Vulnerable Service Principal Name (SPN) candidate for offline TGS ticket cracking."""

    model_config = ConfigDict(extra="allow")

    id: str = Field(default_factory=lambda: f"KRB-{uuid4().hex[:8].upper()}")
    account_name: str
    spn: str
    encryption_type: str = "rc4-hmac"
    is_admin: bool = False
    severity: RiskSeverity = RiskSeverity.HIGH
    hashcat_command: str = ""
    impacket_command: str = ""
    remediation: str = ""

    def to_web_finding(self, domain: str = "CORP.LOCAL") -> WebFinding:
        return WebFinding(
            id=self.id,
            url=f"kerberos://{domain}/{self.account_name}",
            endpoint=f"/kerberos/spn/{self.account_name.lower()}",
            severity=self.severity,
            title=f"[Kerberoast] Service Account '{self.account_name}' exposes SPN '{self.spn}'",
            description=(
                f"User account '{self.account_name}' has Registered SPN '{self.spn}' using {self.encryption_type.upper()}. "
                f"Attackers can request a TGS ticket offline and crack the plaintext password. "
                f"Cracking: {self.hashcat_command}"
            ),
            impact="Offline credential cracking of domain service account leads to direct lateral movement and persistence.",
            remediation=self.remediation,
            cwe_id="CWE-521",
            owasp_tag="A07:2021-Identification and Authentication Failures",
        )


class ASREPRoastFinding(BaseModel):
    """Account configured without Kerberos pre-authentication (DONT_REQ_PREAUTH)."""

    model_config = ConfigDict(extra="allow")

    id: str = Field(default_factory=lambda: f"ASREP-{uuid4().hex[:8].upper()}")
    account_name: str
    severity: RiskSeverity = RiskSeverity.HIGH
    hashcat_command: str = ""
    impacket_command: str = ""
    remediation: str = ""

    def to_web_finding(self, domain: str = "CORP.LOCAL") -> WebFinding:
        return WebFinding(
            id=self.id,
            url=f"kerberos://{domain}/{self.account_name}",
            endpoint=f"/kerberos/asrep/{self.account_name.lower()}",
            severity=self.severity,
            title=f"[AS-REP Roast] Account '{self.account_name}' has Pre-Authentication Disabled",
            description=(
                f"Account '{self.account_name}' has the DONT_REQ_PREAUTH UAC flag set. "
                "Any unauthenticated attacker can request an AS-REP ticket without credentials and crack it offline."
            ),
            impact="Unauthenticated offline password recovery allowing immediate initial access into the domain.",
            remediation=self.remediation,
            cwe_id="CWE-287",
            owasp_tag="A07:2021-Identification and Authentication Failures",
        )


class DelegationRiskFinding(BaseModel):
    """Dangerous delegation configuration allowing ticket forwarding or impersonation."""

    model_config = ConfigDict(extra="allow")

    id: str = Field(default_factory=lambda: f"DEL-{uuid4().hex[:8].upper()}")
    account_name: str
    delegation_type: str  # Unconstrained, Constrained, RBCD
    allowed_targets: list[str] = Field(default_factory=list)
    severity: RiskSeverity = RiskSeverity.HIGH
    description: str = ""
    impact: str = ""
    remediation: str = ""

    def to_web_finding(self, domain: str = "CORP.LOCAL") -> WebFinding:
        return WebFinding(
            id=self.id,
            url=f"kerberos://{domain}/{self.account_name}",
            endpoint=f"/kerberos/delegation/{self.account_name.lower()}",
            severity=self.severity,
            title=f"[{self.delegation_type} Delegation] Dangerous trust on '{self.account_name}'",
            description=self.description,
            impact=self.impact,
            remediation=self.remediation,
            cwe_id="CWE-285",
            owasp_tag="A01:2021-Broken Access Control",
        )


class KerberosAuditor:
    """Evaluates domain-wide Kerberos protocol risks and delegation primitives."""

    @classmethod
    def audit_domain(
        cls,
        users: list[ADUser],
        computers: list[ADComputer],
        domain_name: str = "CORP.LOCAL",
    ) -> dict[str, Any]:
        """Performs complete Kerberos attack surface evaluation."""
        kerberoast_findings: list[KerberoastFinding] = []
        asrep_findings: list[ASREPRoastFinding] = []
        delegation_findings: list[DelegationRiskFinding] = []

        # 1. Audit Users for SPNs & Pre-auth
        for u in users:
            name = u.sam_account_name

            # Kerberoast Check
            if u.is_kerberoastable or u.service_principal_names:
                spn_str = (
                    u.service_principal_names[0]
                    if u.service_principal_names
                    else f"MSSQLSvc/{name}.{domain_name}"
                )
                is_admin = u.is_high_value or u.admin_count > 0
                sev = RiskSeverity.CRITICAL if is_admin else RiskSeverity.HIGH

                kf = KerberoastFinding(
                    account_name=name,
                    spn=spn_str,
                    encryption_type="rc4-hmac",
                    is_admin=is_admin,
                    severity=sev,
                    hashcat_command="hashcat -m 13100 kerberoast.hashes rockyou.txt -r rules/best64.rule",
                    impacket_command=f"impacket-GetUserSPNs '{domain_name}/user:password' -request -outputfile kerberoast.hashes",
                    remediation=(
                        f"Enforce 30+ character passwords or convert account '{name}' to a Group Managed Service Account (gMSA). "
                        "Disable RC4-HMAC encryption in Kerberos ticket configuration."
                    ),
                )
                kerberoast_findings.append(kf)

            # AS-REP Roast Check
            if u.is_asrep_roastable or u.dont_req_preauth:
                af = ASREPRoastFinding(
                    account_name=name,
                    severity=RiskSeverity.HIGH,
                    hashcat_command="hashcat -m 18200 asrep.hashes rockyou.txt",
                    impacket_command=f"impacket-GetNPUsers '{domain_name}/' -usersfile users.txt -format hashcat -outputfile asrep.hashes",
                    remediation=f"Enable 'Do not require Kerberos preauthentication' (clear DONT_REQ_PREAUTH flag) on account '{name}'.",
                )
                asrep_findings.append(af)

            # User Unconstrained Delegation
            if u.unconstrained_delegation:
                df = DelegationRiskFinding(
                    account_name=name,
                    delegation_type="Unconstrained",
                    severity=RiskSeverity.CRITICAL,
                    description=f"User account '{name}' has TRUSTED_FOR_DELEGATION set, caching TGTs of authenticating users.",
                    impact="Compromising this account or host allows harvesting TGTs of Domain Admins connecting to it.",
                    remediation=f"Disable unconstrained delegation on '{name}' and migrate to Constrained Delegation or RBCD.",
                )
                delegation_findings.append(df)

        # 2. Audit Computers for Delegation
        for c in computers:
            c_name = c.sam_account_name or c.dns_host_name or "Computer"
            if c.unconstrained_delegation and not c.is_domain_controller:
                df = DelegationRiskFinding(
                    account_name=c_name,
                    delegation_type="Unconstrained",
                    severity=RiskSeverity.CRITICAL,
                    description=f"Non-DC server '{c_name}' has Unconstrained Delegation enabled.",
                    impact=(
                        f"If an administrative user connects to services on '{c_name}', their full TGT is stored "
                        "in memory and can be extracted with Mimikatz (sekurlsa::tickets) to compromise the domain."
                    ),
                    remediation=f"Remove TRUSTED_FOR_DELEGATION from '{c_name}' and restrict sensitive accounts with NOT_DELEGATED.",
                )
                delegation_findings.append(df)

            if c.allowed_to_delegate_to:
                df = DelegationRiskFinding(
                    account_name=c_name,
                    delegation_type="Constrained (S4U)",
                    allowed_targets=c.allowed_to_delegate_to,
                    severity=RiskSeverity.HIGH,
                    description=(
                        f"Computer '{c_name}' is configured for Constrained Delegation to: "
                        f"{', '.join(c.allowed_to_delegate_to)}"
                    ),
                    impact="Allows S4U2self / S4U2proxy protocol transitions to impersonate any domain user to target SPNs.",
                    remediation="Audit target SPNs and ensure high-value accounts are marked 'Account is sensitive and cannot be delegated'.",
                )
                delegation_findings.append(df)

        return {
            "kerberoast": kerberoast_findings,
            "asrep": asrep_findings,
            "delegation": delegation_findings,
        }

    @classmethod
    def inject_kerberos_edges_into_graph(
        cls,
        graph: Any,
        findings: dict[str, Any],
        domain_users_sid: str,
        domain_admin_sid: str,
    ) -> None:
        """Injects offensive Kerberos relationship edges into the attack graph."""
        for kf in findings.get("kerberoast", []):
            node = graph.get_node(kf.account_name)
            if node:
                edge = ADEdge(
                    source_sid=domain_users_sid,
                    target_sid=node.object_sid,
                    edge_type=ADEdgeType.KERBEROAST,
                    label=f"Kerberoast ({kf.spn})",
                    weight=2.0 if not kf.is_admin else 1.5,
                    remediation_advice=kf.remediation,
                    exploit_primitive=kf.hashcat_command,
                )
                graph.add_edge(edge)

        for af in findings.get("asrep", []):
            node = graph.get_node(af.account_name)
            if node:
                edge = ADEdge(
                    source_sid=domain_users_sid,
                    target_sid=node.object_sid,
                    edge_type=ADEdgeType.ASREP_ROAST,
                    label="AS-REP Roast",
                    weight=1.8,
                    remediation_advice=af.remediation,
                    exploit_primitive=af.hashcat_command,
                )
                graph.add_edge(edge)
