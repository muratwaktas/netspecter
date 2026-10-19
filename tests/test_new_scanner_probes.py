"""
Tests for Enterprise Protocol Probes: LDAP, SNMP, Memcached, Containers, Elasticsearch,
and Vulnerability Correlator Rules 17-20.
"""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from netspecter.core.models import RiskSeverity
from netspecter.scanner.probes.container_probe import ContainerProbe
from netspecter.scanner.probes.elasticsearch_probe import ElasticsearchProbe
from netspecter.scanner.probes.ldap_probe import LdapProbe
from netspecter.scanner.probes.memcached_probe import MemcachedProbe
from netspecter.scanner.probes.registry import ProbeRegistry
from netspecter.scanner.probes.snmp_probe import SnmpProbe
from netspecter.scanner.probes.vuln_correlator import correlate_service_cves


def test_probes_registered_in_registry() -> None:
    registry = ProbeRegistry()
    probes_ldap = registry.get_candidate_probes(389)
    assert any(isinstance(p, LdapProbe) for p in probes_ldap)

    probes_memcached = registry.get_candidate_probes(11211)
    assert any(isinstance(p, MemcachedProbe) for p in probes_memcached)

    probes_docker = registry.get_candidate_probes(2375)
    assert any(isinstance(p, ContainerProbe) for p in probes_docker)

    probes_es = registry.get_candidate_probes(9200)
    assert any(isinstance(p, ElasticsearchProbe) for p in probes_es)

    probes_snmp = registry.get_candidate_probes(161)
    assert any(isinstance(p, SnmpProbe) for p in probes_snmp)


@pytest.mark.asyncio
async def test_ldap_probe_active_directory() -> None:
    probe = LdapProbe()
    assert probe.can_probe(389)
    assert probe.can_probe(3268)

    # Mock response containing domain naming context
    mock_ldap_resp = b"\x30\x45\x02\x01\x01\x64\x40\x04\x00\x30\x3c\x30\x1a\x04\x13defaultNamingContext\x31\x03\x04\x01DC=corp,DC=local"

    with patch.object(probe, "_safe_connect", new=AsyncMock()) as mock_conn:
        reader = AsyncMock()
        reader.read = AsyncMock(return_value=mock_ldap_resp)
        writer = MagicMock()
        writer.drain = AsyncMock()
        writer.wait_closed = AsyncMock()
        mock_conn.return_value = (reader, writer)

        info = await probe.probe("10.0.0.1", 389)
        assert info is not None
        assert info.matched is True
        assert info.service_name == "ldap"
        assert info.product == "Microsoft Active Directory LDAP"
        assert info.os_family == "windows"
        assert info.metadata.get("anonymous_bind") is True


@pytest.mark.asyncio
async def test_memcached_probe_unauthenticated() -> None:
    probe = MemcachedProbe()
    assert probe.can_probe(11211)

    mock_resp = (
        b"STAT pid 456\r\nSTAT uptime 36000\r\nSTAT version 1.6.9\r\nSTAT bytes 1048576\r\nEND\r\n"
    )

    with patch.object(probe, "_safe_connect", new=AsyncMock()) as mock_conn:
        reader = AsyncMock()
        reader.read = AsyncMock(return_value=mock_resp)
        writer = MagicMock()
        writer.drain = AsyncMock()
        writer.wait_closed = AsyncMock()
        mock_conn.return_value = (reader, writer)

        info = await probe.probe("10.0.0.1", 11211)
        assert info is not None
        assert info.matched is True
        assert info.service_name == "memcached"
        assert info.version == "1.6.9"
        assert info.metadata.get("unauthenticated_access") is True


@pytest.mark.asyncio
async def test_container_probe_docker() -> None:
    probe = ContainerProbe()
    assert probe.can_probe(2375)
    assert probe.can_probe(10250)

    mock_docker_resp = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: application/json\r\n\r\n"
        b'{"Version":"20.10.12","ApiVersion":"1.41","Os":"linux","Arch":"amd64"}'
    )

    with patch.object(probe, "_safe_connect", new=AsyncMock()) as mock_conn:
        reader = AsyncMock()
        reader.read = AsyncMock(return_value=mock_docker_resp)
        writer = MagicMock()
        writer.drain = AsyncMock()
        writer.wait_closed = AsyncMock()
        mock_conn.return_value = (reader, writer)

        info = await probe.probe("10.0.0.1", 2375)
        assert info is not None
        assert info.matched is True
        assert info.service_name == "docker"
        assert info.version == "20.10.12"
        assert info.os_family == "linux"
        assert info.metadata.get("unauthenticated_api_exposed") is True


@pytest.mark.asyncio
async def test_elasticsearch_probe_unauthenticated() -> None:
    probe = ElasticsearchProbe()
    assert probe.can_probe(9200)

    mock_es_resp = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: application/json\r\n\r\n"
        b'{"name":"node-1","cluster_name":"prod-cluster","version":{"number":"8.4.1","lucene_version":"9.3.0"},"tagline":"You Know, for Search"}'
    )

    with patch.object(probe, "_safe_connect", new=AsyncMock()) as mock_conn:
        reader = AsyncMock()
        reader.read = AsyncMock(return_value=mock_es_resp)
        writer = MagicMock()
        writer.drain = AsyncMock()
        writer.wait_closed = AsyncMock()
        mock_conn.return_value = (reader, writer)

        info = await probe.probe("10.0.0.1", 9200)
        assert info is not None
        assert info.matched is True
        assert info.service_name == "elasticsearch"
        assert info.version == "8.4.1"
        assert info.metadata.get("cluster_name") == "prod-cluster"
        assert info.metadata.get("unauthenticated_cluster_access") is True


def test_correlate_cves_rules_17_to_20() -> None:
    # Rule 17: Docker
    _, findings_17 = correlate_service_cves(
        service_name="docker",
        product="Docker Engine Daemon API",
        version="20.10.7",
        target_ip="192.168.1.100",
        port=2375,
        metadata={"unauthenticated_api_exposed": True, "is_critical_remote_takeover": True},
    )
    assert len(findings_17) >= 1
    assert findings_17[0].severity == RiskSeverity.CRITICAL
    assert "Docker" in findings_17[0].title

    # Rule 18: Memcached
    cves_18, findings_18 = correlate_service_cves(
        service_name="memcached",
        product="Memcached Cache Server",
        version="1.5.4",
        target_ip="192.168.1.100",
        port=11211,
        metadata={"unauthenticated_access": True},
    )
    assert any("CVE-2018-1000115" in c for c in cves_18)
    assert len(findings_18) >= 1
    assert findings_18[0].severity == RiskSeverity.HIGH

    # Rule 19: LDAP
    _, findings_19 = correlate_service_cves(
        service_name="ldap",
        product="Microsoft Active Directory LDAP",
        version="",
        target_ip="192.168.1.100",
        port=389,
        metadata={"anonymous_bind_allowed": True},
    )
    assert len(findings_19) >= 1
    assert findings_19[0].severity == RiskSeverity.MEDIUM
    assert "Active Directory LDAP" in findings_19[0].title

    # Rule 20: Elasticsearch
    _, findings_20 = correlate_service_cves(
        service_name="elasticsearch",
        product="Elasticsearch Cluster Engine",
        version="7.10.0",
        target_ip="192.168.1.100",
        port=9200,
        metadata={"unauthenticated_cluster_access": True},
    )
    assert len(findings_20) >= 1
    assert findings_20[0].severity == RiskSeverity.HIGH
    assert "Elasticsearch" in findings_20[0].title
