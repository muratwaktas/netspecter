"""
NetSpecter Enterprise Network & Active Directory Security Audit Models.
Defines strongly-typed Pydantic schemas for SMB, LDAP, Kerberos, RDP, and SNMP telemetry,
security vulnerabilities (SMB Signing, MS17-010, SMBGhost, Anonymous Bind, AS-REP Roasting),
and consolidated internal/perimeter network audit reports.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

from netspecter.core.models import RiskSeverity, WebFinding


class SmbSecurityStatus(StrEnum):
    """SMB signing and encryption enforcement posture."""

    REQUIRED = "required"
    ENABLED_NOT_REQUIRED = "enabled_not_required"
    DISABLED = "disabled"
    UNKNOWN = "unknown"


class SmbAuditFinding(BaseModel):
    """Detailed telemetry and vulnerabilities identified on SMB / Samba service."""

    model_config = ConfigDict(extra="allow")

    host: str
    port: int = 445
    dialects_supported: list[str] = Field(default_factory=list)
    selected_dialect: str = ""
    smb_v1_enabled: bool = False
    signing_status: SmbSecurityStatus = SmbSecurityStatus.UNKNOWN
    signing_required: bool = False
    ntlm_relay_vulnerable: bool = False  # True if signing_required == False
    ms17_010_vulnerable: bool = False  # EternalBlue presence
    smbghost_vulnerable: bool = False  # CVE-2020-0796 presence
    null_session_allowed: bool = False
    guest_session_allowed: bool = False
    accessible_shares: list[str] = Field(default_factory=list)
    os_fingerprint: str = ""
    netbios_domain: str = ""
    server_name: str = ""
    dns_domain_name: str = ""
    raw_evidence: dict[str, Any] = Field(default_factory=dict)


class LdapAuditFinding(BaseModel):
    """Active Directory & LDAP service security audit findings."""

    model_config = ConfigDict(extra="allow")

    host: str
    port: int = 389
    ssl: bool = False
    anonymous_bind_allowed: bool = False
    signing_enforced: bool = False
    channel_binding_enforced: bool = False
    naming_contexts: list[str] = Field(default_factory=list)
    default_naming_context: str = ""
    dns_hostname: str = ""
    domain_functionality: str = ""
    forest_functionality: str = ""
    vendor_version: str = ""
    supported_sasl_mechanisms: list[str] = Field(default_factory=list)
    raw_evidence: dict[str, Any] = Field(default_factory=dict)


class KerberosAuditFinding(BaseModel):
    """Active Directory Kerberos domain controller telemetry & vulnerabilities."""

    model_config = ConfigDict(extra="allow")

    host: str
    port: int = 88
    realm: str = ""
    asrep_roastable_accounts: list[str] = Field(default_factory=list)
    preauth_required_accounts: list[str] = Field(default_factory=list)
    user_enumeration_possible: bool = False
    kdc_version: str = ""
    raw_evidence: dict[str, Any] = Field(default_factory=dict)


class RdpAuditFinding(BaseModel):
    """Remote Desktop Protocol (RDP) security posture and encryption audit."""

    model_config = ConfigDict(extra="allow")

    host: str
    port: int = 3389
    nla_supported: bool = False
    nla_required: bool = False
    ssl_supported: bool = False
    rdp_encryption_supported: bool = False
    weak_encryption_allowed: bool = False  # True if NLA is not required
    bluekeep_vulnerable: bool = False  # CVE-2019-0708 indication
    certificate_subject: str = ""
    os_indication: str = ""
    raw_evidence: dict[str, Any] = Field(default_factory=dict)


class SnmpAuditFinding(BaseModel):
    """SNMP management service default credentials and data disclosure findings."""

    model_config = ConfigDict(extra="allow")

    host: str
    port: int = 161
    community_string_found: str | None = None
    system_description: str = ""
    system_name: str = ""
    system_uptime: str = ""
    interfaces_disclosed: list[str] = Field(default_factory=list)
    routes_disclosed: list[str] = Field(default_factory=list)
    is_vulnerable: bool = False


class NetworkAuditReport(BaseModel):
    """Consolidated report across all enterprise network protocol audits."""

    model_config = ConfigDict(extra="allow")

    report_id: str = Field(default_factory=lambda: f"net-{uuid4().hex[:8]}")
    target: str
    smb_findings: list[SmbAuditFinding] = Field(default_factory=list)
    ldap_findings: list[LdapAuditFinding] = Field(default_factory=list)
    kerberos_findings: list[KerberosAuditFinding] = Field(default_factory=list)
    rdp_findings: list[RdpAuditFinding] = Field(default_factory=list)
    snmp_findings: list[SnmpAuditFinding] = Field(default_factory=list)
    duration_seconds: float = 0.0

    @property
    def total_vulnerabilities(self) -> int:
        count = 0
        for s in self.smb_findings:
            if s.ntlm_relay_vulnerable:
                count += 1
            if s.ms17_010_vulnerable:
                count += 1
            if s.smbghost_vulnerable:
                count += 1
            if s.null_session_allowed:
                count += 1
        for ld in self.ldap_findings:
            if ld.anonymous_bind_allowed:
                count += 1
            if not ld.signing_enforced:
                count += 1
        for k in self.kerberos_findings:
            if k.asrep_roastable_accounts:
                count += 1
        for r in self.rdp_findings:
            if r.weak_encryption_allowed:
                count += 1
            if r.bluekeep_vulnerable:
                count += 1
        for sn in self.snmp_findings:
            if sn.is_vulnerable:
                count += 1
        return count

    def to_web_findings(self) -> list[WebFinding]:
        """Converts network protocol audit results into standardized NetSpecter WebFindings."""
        findings: list[WebFinding] = []

        for s in self.smb_findings:
            if s.ntlm_relay_vulnerable:
                findings.append(
                    WebFinding(
                        id=f"smb-relay-{s.host}",
                        title="SMB Signing Disabled (NTLM Relay Vulnerability)",
                        category="Network Protocol Misconfiguration",
                        severity=RiskSeverity.HIGH,
                        endpoint=f"smb://{s.host}:{s.port}",
                        description="SMB Message Signing is not required on the server. Remote unauthenticated attackers on the network can relay captured NTLM authentication to achieve code execution or impersonation.",
                        remediation="Enforce SMB signing via Group Policy: 'Microsoft network server: Digitally sign communications (always) = Enabled'.",
                        cwe_id="CWE-306",
                    )
                )
            if s.ms17_010_vulnerable:
                findings.append(
                    WebFinding(
                        id=f"smb-ms17010-{s.host}",
                        title="MS17-010 EternalBlue Remote Kernel Code Execution",
                        category="Remote Code Execution",
                        severity=RiskSeverity.CRITICAL,
                        endpoint=f"smb://{s.host}:{s.port}",
                        description="Target system is vulnerable to MS17-010 (EternalBlue) memory corruption in SMBv1 srv.sys driver allowing full remote SYSTEM takeover.",
                        remediation="Disable SMBv1 immediately and apply Microsoft Security Bulletin MS17-010 patches.",
                        cwe_id="CWE-119",
                    )
                )
            if s.smbghost_vulnerable:
                findings.append(
                    WebFinding(
                        id=f"smb-ghost-{s.host}",
                        title="CVE-2020-0796 SMBGhost Compression Remote Code Execution",
                        category="Remote Code Execution",
                        severity=RiskSeverity.CRITICAL,
                        endpoint=f"smb://{s.host}:{s.port}",
                        description="Target system is vulnerable to SMBGhost (CVE-2020-0796) buffer overflow in SMBv3.1.1 compression handling.",
                        remediation="Apply Microsoft Security Update for CVE-2020-0796 or disable SMBv3 compression via PowerShell.",
                        cwe_id="CWE-120",
                    )
                )
            if s.null_session_allowed:
                findings.append(
                    WebFinding(
                        id=f"smb-null-{s.host}",
                        title="SMB Anonymous Null Session Permitted",
                        category="Information Disclosure",
                        severity=RiskSeverity.MEDIUM,
                        endpoint=f"smb://{s.host}:{s.port}",
                        description=f"Server allows anonymous unauthenticated null sessions to IPC$. Accessible shares: {', '.join(s.accessible_shares) or 'IPC$'}.",
                        remediation="Restrict anonymous access via 'Network access: Restrict anonymous access to Named Pipes and Shares'.",
                        cwe_id="CWE-200",
                    )
                )

        for ld in self.ldap_findings:
            if ld.anonymous_bind_allowed:
                findings.append(
                    WebFinding(
                        id=f"ldap-anon-{ld.host}",
                        title="Active Directory LDAP Anonymous Bind Permitted",
                        category="Broken Authentication",
                        severity=RiskSeverity.HIGH,
                        endpoint=f"ldap://{ld.host}:{ld.port}",
                        description=f"Active Directory Domain Controller allows anonymous unauthenticated LDAP queries. Default Naming Context: {ld.default_naming_context}. Attackers can enumerate domain structure, users, and groups.",
                        remediation="Set 'LDAPServerIntegrity = 2' and disable anonymous LDAP queries on the domain controller.",
                        cwe_id="CWE-287",
                    )
                )

        for k in self.kerberos_findings:
            if k.asrep_roastable_accounts:
                findings.append(
                    WebFinding(
                        id=f"kerb-asrep-{k.host}",
                        title="Active Directory AS-REP Roasting Vulnerability",
                        category="Credential Theft",
                        severity=RiskSeverity.HIGH,
                        endpoint=f"kerberos://{k.host}:{k.port}",
                        description=f"Domain user accounts identified with 'Do not require Kerberos preauthentication' flag set: {', '.join(k.asrep_roastable_accounts)}. Attackers can request TGT tickets and crack passwords offline.",
                        remediation="Enable Kerberos pre-authentication ('Do not require Kerberos preauthentication' checkbox unchecked) for all user accounts.",
                        cwe_id="CWE-522",
                    )
                )

        for r in self.rdp_findings:
            if r.weak_encryption_allowed:
                findings.append(
                    WebFinding(
                        id=f"rdp-nonla-{r.host}",
                        title="RDP Network Level Authentication (NLA) Not Enforced",
                        category="Authentication Bypass",
                        severity=RiskSeverity.MEDIUM,
                        endpoint=f"rdp://{r.host}:{r.port}",
                        description="Remote Desktop service does not enforce Network Level Authentication (CredSSP). This exposes the Windows login screen, increases denial-of-service attack surface, and enables pre-auth exploits.",
                        remediation="Enforce 'Require computers to use Network Level Authentication to connect' in Remote Desktop settings.",
                        cwe_id="CWE-306",
                    )
                )

        for sn in self.snmp_findings:
            if sn.is_vulnerable and sn.community_string_found:
                findings.append(
                    WebFinding(
                        id=f"snmp-default-{sn.host}",
                        title=f"SNMP Default Community String Disclosed ('{sn.community_string_found}')",
                        category="Information Disclosure",
                        severity=RiskSeverity.HIGH,
                        endpoint=f"snmp://{sn.host}:{sn.port}",
                        description=f"SNMP daemon responds to default/public community string '{sn.community_string_found}'. System details: {sn.system_description[:100]}...",
                        remediation="Disable SNMPv1/v2c, migrate to SNMPv3 with SHA/AES encryption, or change default community strings.",
                        cwe_id="CWE-1188",
                    )
                )

        return findings
