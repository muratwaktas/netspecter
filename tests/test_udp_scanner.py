"""
Tests for NetSpecter High-Performance UDP Scanner & Service Fingerprinting.
"""

from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from netspecter.core.models import PortStatus, RiskSeverity
from netspecter.scanner.udp_scanner import (
    TOP_UDP_PORTS,
    _UDPClientProtocol,
    parse_udp_response,
    scan_host_udp_ports,
    scan_single_udp_port,
)


def test_top_udp_ports_list() -> None:
    assert 53 in TOP_UDP_PORTS
    assert 123 in TOP_UDP_PORTS
    assert 161 in TOP_UDP_PORTS
    assert 11211 in TOP_UDP_PORTS


def test_parse_udp_dns_recursion() -> None:
    # DNS header with RA (Recursion Available) bit set: 0x80 in byte 3
    raw_dns = b"\x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00" + b"\x00" * 20
    srv, findings = parse_udp_response(53, raw_dns)

    assert srv.name == "dns"
    assert len(findings) == 1
    assert findings[0].severity == RiskSeverity.MEDIUM
    assert "Recursion" in findings[0].title


def test_parse_udp_ntp_response() -> None:
    # 48 bytes NTP response, stratum = 2 (byte 1)
    raw_ntp = b"\x24\x02\x00\xef" + b"\x00" * 44
    srv, findings = parse_udp_response(123, raw_ntp)

    assert srv.name == "ntp"
    assert srv.metadata.get("stratum") == 2
    assert len(findings) == 1
    assert findings[0].severity == RiskSeverity.LOW


def test_parse_udp_netbios_response() -> None:
    # NetBIOS response with 2 names
    raw_netbios = b"\x00" * 56 + bytes([2]) + b"\x00" * 36
    srv, findings = parse_udp_response(137, raw_netbios)

    assert srv.name == "netbios-ns"
    assert srv.metadata.get("num_netbios_names") == 2
    assert len(findings) == 1
    assert findings[0].severity == RiskSeverity.MEDIUM


def test_parse_udp_snmp_response() -> None:
    raw_snmp = b"\x30\x29\x02\x01\x00\x04\x06public\xa2\x1cLinux debian 5.10.0"
    srv, findings = parse_udp_response(161, raw_snmp)

    assert srv.name == "snmp"
    assert "Linux" in (srv.banner or "")
    assert len(findings) == 1
    assert findings[0].severity == RiskSeverity.HIGH
    assert "public" in findings[0].title


def test_parse_udp_ssdp_response() -> None:
    raw_ssdp = b"HTTP/1.1 200 OK\r\nServer: Linux/3.14 UPnP/1.0 Sonos/56.0\r\nST: ssdp:all\r\n\r\n"
    srv, findings = parse_udp_response(1900, raw_ssdp)

    assert srv.name == "ssdp"
    assert "HTTP/1.1 200 OK" in (srv.banner or "")
    assert len(findings) == 1
    assert findings[0].severity == RiskSeverity.MEDIUM


def test_parse_udp_memcached_amplification() -> None:
    raw_memcached = b"\x00\x00\x00\x00\x00\x01\x00\x00STAT pid 1234\r\nSTAT uptime 4567\r\nEND\r\n"
    srv, findings = parse_udp_response(11211, raw_memcached)

    assert srv.name == "memcached"
    assert len(findings) == 1
    assert findings[0].severity == RiskSeverity.CRITICAL
    assert "CVE-2018-1000115" in findings[0].title


@pytest.mark.asyncio
async def test_udp_client_protocol_lifecycle() -> None:
    loop = asyncio.get_running_loop()
    fut: asyncio.Future[bytes] = loop.create_future()
    proto = _UDPClientProtocol(b"test-probe", fut)

    mock_transport = MagicMock(spec=asyncio.DatagramTransport)
    proto.connection_made(mock_transport)
    mock_transport.sendto.assert_called_once_with(b"test-probe")

    proto.datagram_received(b"response-data", ("127.0.0.1", 123))
    assert fut.done()
    assert await fut == b"response-data"
    mock_transport.close.assert_called_once()


@pytest.mark.asyncio
async def test_scan_single_udp_port_open() -> None:
    loop = asyncio.get_running_loop()

    async def fake_create_endpoint(proto_factory, remote_addr):
        transport = MagicMock()
        proto = proto_factory()
        # Simulate response
        loop.call_soon(proto.datagram_received, b"HTTP/1.1 200 OK\r\n", remote_addr)
        return transport, proto

    with patch.object(loop, "create_datagram_endpoint", side_effect=fake_create_endpoint):
        port_finding, findings = await scan_single_udp_port("127.0.0.1", 1900, timeout=1.0)
        assert port_finding is not None
        assert port_finding.port == 1900
        assert port_finding.protocol == "udp"
        assert port_finding.status == PortStatus.OPEN
        assert len(findings) == 1


@pytest.mark.asyncio
async def test_scan_single_udp_port_timeout() -> None:
    loop = asyncio.get_running_loop()

    async def fake_create_endpoint(proto_factory, remote_addr):
        transport = MagicMock()
        proto = proto_factory()
        # Do not send datagram, causing timeout
        return transport, proto

    with patch.object(loop, "create_datagram_endpoint", side_effect=fake_create_endpoint):
        port_finding, findings = await scan_single_udp_port("127.0.0.1", 53, timeout=0.1)
        assert port_finding is None
        assert findings == []


@pytest.mark.asyncio
async def test_scan_host_udp_ports_orchestration() -> None:
    with patch(
        "netspecter.scanner.udp_scanner.scan_single_udp_port",
        new=AsyncMock(return_value=(None, [])),
    ) as mock_scan:
        host, findings = await scan_host_udp_ports("10.0.0.1", ports=[53, 123], timeout=0.5)
        assert host.ip == "10.0.0.1"
        assert mock_scan.call_count == 2
        assert len(host.ports) == 0
        assert len(findings) == 0
