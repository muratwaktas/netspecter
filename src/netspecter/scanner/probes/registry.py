"""
NetSpecter Central Protocol Probe Registry & Orchestrator.
Coordinates protocol-specific probes, synthesizes Common Platform Enumerations (CPE 2.3),
and executes automated CVE / vulnerability correlation.
"""

from __future__ import annotations

import logging

from netspecter.core.models import ServiceInfo, WebFinding
from netspecter.scanner.probes.base import BaseProbe
from netspecter.scanner.probes.container_probe import ContainerProbe
from netspecter.scanner.probes.cpe import generate_cpe_23
from netspecter.scanner.probes.dns_probe import DnsProbe
from netspecter.scanner.probes.elasticsearch_probe import ElasticsearchProbe
from netspecter.scanner.probes.ftp_probe import FtpProbe
from netspecter.scanner.probes.http_probe import HttpProbe
from netspecter.scanner.probes.ldap_probe import LdapProbe
from netspecter.scanner.probes.memcached_probe import MemcachedProbe
from netspecter.scanner.probes.models import ProbeResult
from netspecter.scanner.probes.mongo_probe import MongoProbe
from netspecter.scanner.probes.mysql_probe import MysqlProbe
from netspecter.scanner.probes.postgres_probe import PostgresProbe
from netspecter.scanner.probes.rdp_probe import RdpProbe
from netspecter.scanner.probes.redis_probe import RedisProbe
from netspecter.scanner.probes.smb_probe import SmbProbe
from netspecter.scanner.probes.smtp_probe import SmtpProbe
from netspecter.scanner.probes.snmp_probe import SnmpProbe
from netspecter.scanner.probes.ssh_probe import SshProbe
from netspecter.scanner.probes.tls_probe import TlsProbe
from netspecter.scanner.probes.vnc_probe import VncProbe
from netspecter.scanner.probes.vuln_correlator import correlate_service_cves
from netspecter.scanner.signatures import get_default_service

logger = logging.getLogger("netspecter.scanner.probes.registry")


class ProbeRegistry:
    """Registry managing protocol probes and coordinating deep service fingerprinting."""

    def __init__(self) -> None:
        self._probes: list[BaseProbe] = []
        self._register_default_probes()

    def _register_default_probes(self) -> None:
        """Initializes default suite of deep protocol probes in prioritized order."""
        probes: list[BaseProbe] = [
            SshProbe(),
            MysqlProbe(),
            PostgresProbe(),
            RedisProbe(),
            SmbProbe(),
            FtpProbe(),
            SmtpProbe(),
            MongoProbe(),
            LdapProbe(),
            SnmpProbe(),
            MemcachedProbe(),
            ContainerProbe(),
            ElasticsearchProbe(),
            RdpProbe(),
            VncProbe(),
            DnsProbe(),
            TlsProbe(),
            HttpProbe(),
        ]
        for p in probes:
            self.register(p)

    def register(self, probe: BaseProbe) -> None:
        """Registers a protocol probe."""
        self._probes.append(probe)
        self._probes.sort(key=lambda x: x.priority)

    @property
    def probes(self) -> list[BaseProbe]:
        """Returns all registered probes."""
        return list(self._probes)

    def get_candidate_probes(self, port: int, banner: str | None = None) -> list[BaseProbe]:
        """
        Determines the optimal sequence of probes for a given port.
        Port-specific probes run first, followed by adaptive fallbacks (TLS / HTTP).
        """
        matched: list[BaseProbe] = []
        fallbacks: list[BaseProbe] = []

        for p in self._probes:
            if p.can_probe(port, banner):
                matched.append(p)
            elif isinstance(p, (TlsProbe, HttpProbe)) and p not in matched:
                fallbacks.append(p)

        # Order: matched specific probes first, then fallbacks
        return matched + fallbacks

    async def probe_service(
        self,
        ip: str,
        port: int,
        timeout: float = 2.0,
        preliminary_banner: str | None = None,
    ) -> tuple[ServiceInfo, list[WebFinding]]:
        """
        Executes deep protocol analysis on an open TCP port.
        Returns synthesized ServiceInfo and any detected high-confidence vulnerability findings.
        """
        candidates = self.get_candidate_probes(port, preliminary_banner)
        best_result: ProbeResult | None = None

        for probe in candidates:
            try:
                res = await probe.probe(ip, port, timeout=timeout, banner=preliminary_banner)
                if res and res.matched:
                    best_result = res
                    break
            except Exception as e:
                logger.debug("Probe %s failed on %s:%d: %s", probe.name, ip, port, e)

        default_name, is_tls_default = get_default_service(port)

        if best_result:
            product = best_result.product
            version = best_result.version
            cpe = best_result.cpe or generate_cpe_23(product, version)
            metadata = best_result.metadata or {}

            # Correlate CVEs and high-impact vulnerabilities
            cves, findings = correlate_service_cves(
                service_name=best_result.service_name,
                product=product,
                version=version,
                target_ip=ip,
                port=port,
                metadata=metadata,
            )

            service_info = ServiceInfo(
                name=best_result.service_name,
                banner=best_result.banner,
                product=product,
                version=version,
                extra_info=best_result.extra_info,
                ssl_enabled=best_result.ssl_enabled,
                cpe=cpe,
                os_family=best_result.os_family,
                device_type=best_result.device_type,
                tls_cert_subject=best_result.tls_cert_subject,
                tls_cert_issuer=best_result.tls_cert_issuer,
                metadata=metadata,
                cves=list(dict.fromkeys(best_result.cves + cves)),
            )
            return service_info, findings

        # Baseline fallback when no deep probe matched
        cpe = generate_cpe_23(default_name, None)
        cves, findings = correlate_service_cves(
            service_name=default_name,
            product=None,
            version=None,
            target_ip=ip,
            port=port,
            metadata={},
        )
        service_info = ServiceInfo(
            name=default_name,
            banner=preliminary_banner,
            ssl_enabled=is_tls_default,
            cpe=cpe,
            cves=cves,
        )
        return service_info, findings


_default_registry: ProbeRegistry | None = None


def get_default_probe_registry() -> ProbeRegistry:
    """Returns the singleton global probe registry."""
    global _default_registry
    if _default_registry is None:
        _default_registry = ProbeRegistry()
    return _default_registry
