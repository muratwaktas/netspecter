"""
NetSpecter Enterprise Network & Active Directory Audit Orchestration Engine.
Coordinates concurrent, asynchronous low-level protocol audits across SMB, LDAP,
Kerberos, RDP, and SNMP services against single hosts, hostname ranges, or CIDR subnets.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import time
from typing import Any

from netspecter.audit.network.kerberos_auditor import AsyncKerberosAuditor
from netspecter.audit.network.ldap_auditor import AsyncLdapAuditor
from netspecter.audit.network.models import (
    KerberosAuditFinding,
    LdapAuditFinding,
    NetworkAuditReport,
    RdpAuditFinding,
    SmbAuditFinding,
    SnmpAuditFinding,
)
from netspecter.audit.network.rdp_auditor import AsyncRdpAuditor
from netspecter.audit.network.smb_auditor import AsyncSmbAuditor
from netspecter.audit.network.snmp_auditor import AsyncSnmpAuditor

logger = logging.getLogger("netspecter.audit.network.engine")


class AsyncNetworkAuditor:
    """
    Enterprise Network Protocol & Active Directory Security Auditor.
    Runs non-destructive, high-fidelity security posture inspections across:
    - SMB (v1, Signing Enforcement, NTLM Relay, MS17-010, SMBGhost, Null Sessions)
    - LDAP (Anonymous Bind, RootDSE, Signing / Channel Binding, Domain Functionality)
    - Kerberos (AS-REP Roasting, KDC Error User Enumeration, Realm Resolution)
    - RDP (NLA Enforcement, CredSSP, BlueKeep Indicator, SSL Certificate CN/SAN)
    - SNMP (Default Community Strings: public/private, MIB-II Information Disclosure)
    """

    def __init__(
        self,
        timeout: float = 4.0,
        concurrency: int = 20,
    ) -> None:
        self.timeout = timeout
        self.concurrency = concurrency
        self.smb_auditor = AsyncSmbAuditor(timeout=timeout)
        self.ldap_auditor = AsyncLdapAuditor(timeout=timeout)
        self.kerberos_auditor = AsyncKerberosAuditor(timeout=timeout)
        self.rdp_auditor = AsyncRdpAuditor(timeout=timeout)
        self.snmp_auditor = AsyncSnmpAuditor(timeout=timeout)

    async def audit_host(
        self,
        host: str,
        smb_port: int = 445,
        ldap_port: int = 389,
        kerberos_port: int = 88,
        rdp_port: int = 3389,
        snmp_port: int = 161,
        kerberos_realm: str = "CORP.LOCAL",
        kerberos_users: list[str] | None = None,
        snmp_communities: list[str] | None = None,
        protocols: list[str] | None = None,
    ) -> NetworkAuditReport:
        """Audits a single host across all enabled enterprise network protocols."""
        start_time = time.monotonic()
        report = NetworkAuditReport(target=host)
        enabled_protos = [
            p.lower() for p in (protocols or ["smb", "ldap", "kerberos", "rdp", "snmp"])
        ]

        tasks: list[asyncio.Task[Any]] = []

        # 1. SMB Audit Task
        if "smb" in enabled_protos:
            tasks.append(
                asyncio.create_task(
                    self._safe_smb_audit(host, smb_port),
                    name="smb_task",
                )
            )

        # 2. LDAP Audit Task
        if "ldap" in enabled_protos:
            tasks.append(
                asyncio.create_task(
                    self._safe_ldap_audit(host, ldap_port),
                    name="ldap_task",
                )
            )

        # 3. Kerberos Audit Task
        if "kerberos" in enabled_protos:
            tasks.append(
                asyncio.create_task(
                    self._safe_kerberos_audit(host, kerberos_port, kerberos_realm, kerberos_users),
                    name="kerberos_task",
                )
            )

        # 4. RDP Audit Task
        if "rdp" in enabled_protos:
            tasks.append(
                asyncio.create_task(
                    self._safe_rdp_audit(host, rdp_port),
                    name="rdp_task",
                )
            )

        # 5. SNMP Audit Task
        if "snmp" in enabled_protos:
            tasks.append(
                asyncio.create_task(
                    self._safe_snmp_audit(host, snmp_port, snmp_communities),
                    name="snmp_task",
                )
            )

        results = await asyncio.gather(*tasks, return_exceptions=True)

        for res in results:
            if isinstance(res, Exception) or res is None:
                continue
            # Route by class type
            if isinstance(res, SmbAuditFinding):
                report.smb_findings.append(res)
            elif isinstance(res, LdapAuditFinding):
                report.ldap_findings.append(res)
            elif isinstance(res, KerberosAuditFinding):
                report.kerberos_findings.append(res)
            elif isinstance(res, RdpAuditFinding):
                report.rdp_findings.append(res)
            elif isinstance(res, SnmpAuditFinding):
                report.snmp_findings.append(res)

        report.duration_seconds = round(time.monotonic() - start_time, 2)
        logger.info(
            "network_audit_completed target=%s total_vulns=%d duration=%.2f",
            host,
            report.total_vulnerabilities,
            report.duration_seconds,
        )
        return report

    async def audit_network(
        self,
        target_cidr_or_list: str | list[str],
        protocols: list[str] | None = None,
        kerberos_realm: str = "CORP.LOCAL",
    ) -> list[NetworkAuditReport]:
        """Audits an entire CIDR subnet or list of targets concurrently."""
        hosts: list[str] = []
        if isinstance(target_cidr_or_list, str):
            if "/" in target_cidr_or_list:
                try:
                    net = ipaddress.ip_network(target_cidr_or_list, strict=False)
                    hosts = [str(ip) for ip in net.hosts()]
                except ValueError:
                    hosts = [target_cidr_or_list]
            else:
                hosts = [target_cidr_or_list]
        else:
            hosts = target_cidr_or_list

        sem = asyncio.Semaphore(self.concurrency)

        async def _bound_audit(h: str) -> NetworkAuditReport:
            async with sem:
                return await self.audit_host(
                    h,
                    protocols=protocols,
                    kerberos_realm=kerberos_realm,
                )

        reports = await asyncio.gather(*[_bound_audit(h) for h in hosts])
        return list(reports)

    async def _safe_smb_audit(self, host: str, port: int) -> Any:
        try:
            # Pre-flight check port connectivity
            if not await self._is_port_open(host, port):
                return None
            return await self.smb_auditor.audit_host(host, port=port)
        except Exception as e:
            logger.debug("smb_audit_error host=%s error=%s", host, e)
            return None

    async def _safe_ldap_audit(self, host: str, port: int) -> Any:
        try:
            if not await self._is_port_open(host, port):
                return None
            return await self.ldap_auditor.audit_host(host, port=port)
        except Exception as e:
            logger.debug("ldap_audit_error host=%s error=%s", host, e)
            return None

    async def _safe_kerberos_audit(
        self,
        host: str,
        port: int,
        realm: str,
        users: list[str] | None,
    ) -> Any:
        try:
            if not await self._is_port_open(host, port):
                return None
            return await self.kerberos_auditor.audit_host(
                host, port=port, realm=realm, user_list=users
            )
        except Exception as e:
            logger.debug("kerberos_audit_error host=%s error=%s", host, e)
            return None

    async def _safe_rdp_audit(self, host: str, port: int) -> Any:
        try:
            if not await self._is_port_open(host, port):
                return None
            return await self.rdp_auditor.audit_host(host, port=port)
        except Exception as e:
            logger.debug("rdp_audit_error host=%s error=%s", host, e)
            return None

    async def _safe_snmp_audit(
        self,
        host: str,
        port: int,
        communities: list[str] | None,
    ) -> Any:
        try:
            # SNMP is UDP, probe directly
            return await self.snmp_auditor.audit_host(host, port=port, communities=communities)
        except Exception as e:
            logger.debug("snmp_audit_error host=%s error=%s", host, e)
            return None

    async def _is_port_open(self, host: str, port: int) -> bool:
        """Fast TCP connectivity pre-flight check."""
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port),
                timeout=min(self.timeout, 1.5),
            )
            writer.close()
            await writer.wait_closed()
            return True
        except Exception:
            return False
