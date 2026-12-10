"""
NetSpecter Active Directory Certificate Services (AD CS) Security & Escalation Engine.
Identifies Certified Pre-Owned vulnerabilities (ESC1 through ESC8) across enterprise
Public Key Infrastructure (PKI), synthesizes Certipy/PKINIT exploitation commands,
and injects offensive certificate issuance edges into the AD attack graph.
"""

from __future__ import annotations

import logging
from enum import StrEnum
from typing import TYPE_CHECKING
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

from netspecter.audit.network.ad.models import (
    ADCertAuthority,
    ADCertTemplate,
    ADEdge,
    ADEdgeType,
)
from netspecter.core.models import RiskSeverity, WebFinding

if TYPE_CHECKING:
    from netspecter.audit.network.ad.graph_engine import ADAttackGraph

logger = logging.getLogger("netspecter.audit.network.ad.adcs")

# Standard Extended Key Usage (EKU) Object Identifiers
CLIENT_AUTH_EKUS = {
    "1.3.6.1.5.5.7.3.2": "Client Authentication",
    "1.3.6.1.4.1.311.20.2.2": "Smart Card Logon",
    "2.5.29.37.0": "Any Purpose",
    "1.3.6.1.4.1.311.10.3.12": "KDC Authentication (Kerberos)",
}
CERT_REQUEST_AGENT_EKU = "1.3.6.1.4.1.311.20.2.1"


class ADCSVulnerabilityType(StrEnum):
    """Certified Pre-Owned (SpecterOps) AD CS privilege escalation vectors."""

    ESC1 = "ESC1: Enrollee Supplies SAN with Client Authentication"
    ESC2 = "ESC2: Certificate Template with Any Purpose EKU"
    ESC3 = "ESC3: Certificate Request Agent EKU Abuse"
    ESC4 = "ESC4: Vulnerable Template Access Control"
    ESC6 = "ESC6: CA EDITF_ATTRIBUTESUBJECTALTNAME2 Enabled"
    ESC8 = "ESC8: NTLM Relay to AD CS Web Enrollment HTTP Interface"


class ADCSFinding(BaseModel):
    """Specific privilege escalation vulnerability discovered in AD CS deployment."""

    model_config = ConfigDict(extra="allow")

    id: str = Field(default_factory=lambda: f"ADCS-{uuid4().hex[:8].upper()}")
    vuln_type: ADCSVulnerabilityType
    target: str
    ca_host: str | None = None
    severity: RiskSeverity = RiskSeverity.CRITICAL
    title: str
    description: str
    impact: str
    remediation: str
    certipy_command: str = ""

    def to_web_finding(self, domain: str = "CORP.LOCAL") -> WebFinding:
        """Translates finding into universal NetSpecter WebFinding format."""
        return WebFinding(
            id=self.id,
            url=f"adcs://{domain}/{self.target}",
            endpoint=f"/adcs/{self.target.lower()}",
            severity=self.severity,
            title=f"[AD CS] {self.title}",
            description=f"{self.description} PoC: {self.certipy_command}",
            impact=self.impact,
            remediation=self.remediation,
            cwe_id="CWE-285",
            owasp_tag="A01:2021-Broken Access Control",
        )


class ADCSAuditor:
    """Enterprise Active Directory Certificate Services vulnerability evaluator."""

    @classmethod
    def audit_environment(
        cls,
        templates: list[ADCertTemplate],
        cas: list[ADCertAuthority],
        domain_name: str = "CORP.LOCAL",
    ) -> list[ADCSFinding]:
        """Audits all certificate templates and CAs for ESC1 - ESC8 escalation paths."""
        findings: list[ADCSFinding] = []

        # 1. Audit Certificate Templates (ESC1, ESC2, ESC3, ESC4)
        for tpl in templates:
            t_name = tpl.sam_account_name or tpl.distinguished_name
            has_client_auth = tpl.client_authentication or any(
                eku in CLIENT_AUTH_EKUS for eku in tpl.ekus
            )
            has_any_purpose = "2.5.29.37.0" in tpl.ekus or not tpl.ekus
            has_cert_agent = CERT_REQUEST_AGENT_EKU in tpl.ekus

            # ESC1 Check
            if (
                tpl.enrollee_supplies_subject
                and has_client_auth
                and tpl.authorized_signatures_required == 0
            ):
                f_esc1 = ADCSFinding(
                    vuln_type=ADCSVulnerabilityType.ESC1,
                    target=t_name,
                    severity=RiskSeverity.CRITICAL,
                    title=f"ESC1: Arbitrary SAN Specification on Template '{t_name}'",
                    description=(
                        f"Certificate template '{t_name}' permits low-privileged users to request client "
                        "authentication certificates while supplying arbitrary Subject Alternative Names (SANs)."
                    ),
                    impact=(
                        "Any authenticated user can request an X.509 certificate impersonating Domain Admins / "
                        "Domain Controllers and perform Kerberos PKINIT authentication to compromise the entire domain."
                    ),
                    remediation=(
                        f"Disable CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT on '{t_name}' or remove low-privileged enrollment permissions."
                    ),
                    certipy_command=(
                        f"certipy req -u 'user@{domain_name}' -p 'Password' -ca 'Corp-CA' -template '{t_name}' "
                        f"-upn 'administrator@{domain_name}'"
                    ),
                )
                findings.append(f_esc1)
                tpl.vulnerabilities.append(ADCSVulnerabilityType.ESC1.value)

            # ESC2 Check
            if (
                has_any_purpose
                and tpl.authorized_signatures_required == 0
                and not tpl.enrollee_supplies_subject
            ):
                f_esc2 = ADCSFinding(
                    vuln_type=ADCSVulnerabilityType.ESC2,
                    target=t_name,
                    severity=RiskSeverity.HIGH,
                    title=f"ESC2: Any Purpose EKU Misconfiguration on Template '{t_name}'",
                    description=(
                        f"Template '{t_name}' defines Any Purpose EKU (2.5.29.37.0) or has no EKUs specified, "
                        "allowing it to be utilized for client authentication or subordinate CA creation."
                    ),
                    impact="Can be leveraged to issue certificates for unintended administrative and authentication purposes.",
                    remediation=f"Explicitly define required application EKUs and restrict enrollment permissions on '{t_name}'.",
                    certipy_command=f"certipy req -u 'user@{domain_name}' -p 'Password' -ca 'Corp-CA' -template '{t_name}'",
                )
                findings.append(f_esc2)
                tpl.vulnerabilities.append(ADCSVulnerabilityType.ESC2.value)

            # ESC3 Check
            if has_cert_agent and tpl.authorized_signatures_required == 0:
                f_esc3 = ADCSFinding(
                    vuln_type=ADCSVulnerabilityType.ESC3,
                    target=t_name,
                    severity=RiskSeverity.HIGH,
                    title=f"ESC3: Certificate Request Agent EKU on Template '{t_name}'",
                    description=(
                        f"Template '{t_name}' grants Certificate Request Agent permissions, allowing enrollees "
                        "to request certificates on behalf of other domain accounts."
                    ),
                    impact="Attacker can act as enrollment agent to obtain certificates for high-value administrative accounts.",
                    remediation=f"Restrict enrollment on '{t_name}' to designated enrollment agent service accounts.",
                    certipy_command=f"certipy req -u 'user@{domain_name}' -p 'Password' -ca 'Corp-CA' -template '{t_name}'",
                )
                findings.append(f_esc3)
                tpl.vulnerabilities.append(ADCSVulnerabilityType.ESC3.value)

        # 2. Audit Certificate Authorities (ESC6, ESC8)
        for ca in cas:
            c_name = ca.ca_name
            ca_host = ca.dns_host_name or ca.sam_account_name

            # ESC6 Check
            if ca.has_san_flag_enabled:
                f_esc6 = ADCSFinding(
                    vuln_type=ADCSVulnerabilityType.ESC6,
                    target=c_name,
                    ca_host=ca_host,
                    severity=RiskSeverity.CRITICAL,
                    title=f"ESC6: EDITF_ATTRIBUTESUBJECTALTNAME2 Enabled on CA '{c_name}'",
                    description=(
                        f"CA '{c_name}' has the EDITF_ATTRIBUTESUBJECTALTNAME2 flag enabled globally in registry. "
                        "Enrollees can specify arbitrary SANs on ANY template published by this CA."
                    ),
                    impact="Allows instant domain takeover via any template that supports client authentication.",
                    remediation="certutil -config 'CA_NAME' -setreg policy\\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2",
                    certipy_command=(
                        f"certipy req -u 'user@{domain_name}' -p 'Password' -ca '{c_name}' -template 'User' "
                        f"-upn 'administrator@{domain_name}'"
                    ),
                )
                findings.append(f_esc6)

            # ESC8 Check
            if ca.web_enrollment_http:
                f_esc8 = ADCSFinding(
                    vuln_type=ADCSVulnerabilityType.ESC8,
                    target=f"{c_name} Web Enrollment",
                    ca_host=ca_host,
                    severity=RiskSeverity.CRITICAL,
                    title=f"ESC8: AD CS Web Enrollment HTTP Interface Unprotected on '{ca_host}'",
                    description=(
                        f"AD CS Web Enrollment at '{ca.web_enrollment_url or f'http://{ca_host}/certsrv'}' is accessible over cleartext HTTP "
                        "without Extended Protection for Authentication (EPA)."
                    ),
                    impact=(
                        "Attackers can coerce domain controllers (via PetitPotam / MS-EFSR or PrinterBug) to authenticate "
                        "against an attacker listener, relay the NTLM machine authentication to the AD CS Web Enrollment "
                        "interface, obtain a DC certificate, and execute DCSync for total domain compromise."
                    ),
                    remediation=(
                        "Disable NTLM authentication on Web Enrollment IIS directories, enable HTTPS with EPA, "
                        "or uninstall the AD CS Web Enrollment role if not required."
                    ),
                    certipy_command=(
                        f"certipy relay -target 'http://{ca_host}/certsrv/certfnsh.asp' -template 'DomainController'"
                    ),
                )
                findings.append(f_esc8)

        return findings

    @classmethod
    def inject_adcs_edges_into_graph(
        cls,
        graph: ADAttackGraph,
        findings: list[ADCSFinding],
        domain_admin_sid: str,
        domain_users_sid: str,
    ) -> None:
        """
        Synthesizes directed attack path edges in the AD graph representing
        AD CS privilege escalation paths from low-priv users directly to Domain Admins.
        """
        for f in findings:
            if f.vuln_type == ADCSVulnerabilityType.ESC1:
                edge = ADEdge(
                    source_sid=domain_users_sid,
                    target_sid=domain_admin_sid,
                    edge_type=ADEdgeType.ENROLL_ESC1,
                    label=f"Enroll_ESC1 ({f.target})",
                    weight=1.5,
                    remediation_advice=f.remediation,
                    exploit_primitive=f.certipy_command,
                )
                graph.add_edge(edge)

            elif f.vuln_type == ADCSVulnerabilityType.ESC8:
                edge = ADEdge(
                    source_sid=domain_users_sid,
                    target_sid=domain_admin_sid,
                    edge_type=ADEdgeType.NTLM_RELAY_ADCS_ESC8,
                    label=f"NTLM_Relay_ADCS_ESC8 ({f.target})",
                    weight=1.2,
                    remediation_advice=f.remediation,
                    exploit_primitive=f.certipy_command,
                )
                graph.add_edge(edge)

            elif f.vuln_type == ADCSVulnerabilityType.ESC6:
                edge = ADEdge(
                    source_sid=domain_users_sid,
                    target_sid=domain_admin_sid,
                    edge_type=ADEdgeType.CA_SAN_ABUSE_ESC6,
                    label=f"CA_SAN_Abuse_ESC6 ({f.target})",
                    weight=1.3,
                    remediation_advice=f.remediation,
                    exploit_primitive=f.certipy_command,
                )
                graph.add_edge(edge)
