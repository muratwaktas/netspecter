"""
Unit and integration tests for NetSpecter Deep Protocol Probes,
NIST CPE 2.3 synthesis, and CVE vulnerability correlation engine.
"""

from __future__ import annotations

from unittest.mock import AsyncMock, patch

import pytest

from netspecter.core.models import RiskSeverity, ServiceInfo
from netspecter.scanner.banner import identify_service_with_findings
from netspecter.scanner.probes.cpe import generate_cpe_23
from netspecter.scanner.probes.dns_probe import DnsProbe
from netspecter.scanner.probes.ftp_probe import FtpProbe
from netspecter.scanner.probes.http_probe import HttpProbe
from netspecter.scanner.probes.mongo_probe import MongoProbe
from netspecter.scanner.probes.mysql_probe import MysqlProbe
from netspecter.scanner.probes.postgres_probe import PostgresProbe
from netspecter.scanner.probes.rdp_probe import RdpProbe
from netspecter.scanner.probes.redis_probe import RedisProbe
from netspecter.scanner.probes.registry import ProbeRegistry, get_default_probe_registry
from netspecter.scanner.probes.smb_probe import SmbProbe
from netspecter.scanner.probes.smtp_probe import SmtpProbe
from netspecter.scanner.probes.ssh_probe import SshProbe
from netspecter.scanner.probes.vnc_probe import VncProbe
from netspecter.scanner.probes.vuln_correlator import correlate_service_cves


class MockStreamWriter:
    """Mock StreamWriter helper to cleanly simulate async socket writes."""

    def __init__(self) -> None:
        self.written_bytes = bytearray()
        self.closed = False

    def write(self, data: bytes) -> None:
        self.written_bytes.extend(data)

    async def drain(self) -> None:
        pass

    def close(self) -> None:
        self.closed = True

    async def wait_closed(self) -> None:
        pass


# =====================================================================
# 1. CPE 2.3 Synthesizer Tests
# =====================================================================


def test_generate_cpe_23_known_products() -> None:
    assert generate_cpe_23("OpenSSH", "9.6p1") == "cpe:2.3:a:openbsd:openssh:9.6p1:*:*:*:*:*:*:*"
    assert generate_cpe_23("nginx", "1.24.0") == "cpe:2.3:a:f5:nginx:1.24.0:*:*:*:*:*:*:*"
    assert (
        generate_cpe_23("Apache", "2.4.49") == "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"
    )
    assert generate_cpe_23("Redis", "7.0.5") == "cpe:2.3:a:redis:redis:7.0.5:*:*:*:*:*:*:*"
    assert (
        generate_cpe_23("PostgreSQL", "15.2")
        == "cpe:2.3:a:postgresql:postgresql:15.2:*:*:*:*:*:*:*"
    )
    assert generate_cpe_23("MySQL", "8.0.32") == "cpe:2.3:a:oracle:mysql:8.0.32:*:*:*:*:*:*:*"
    assert generate_cpe_23("vsftpd", "2.3.4") == "cpe:2.3:a:beasts:vsftpd:2.3.4:*:*:*:*:*:*:*"
    assert generate_cpe_23("Postfix", "3.6.4") == "cpe:2.3:a:postfix:postfix:3.6.4:*:*:*:*:*:*:*"
    assert generate_cpe_23("MongoDB", "6.0.4") == "cpe:2.3:a:mongodb:mongodb:6.0.4:*:*:*:*:*:*:*"


def test_generate_cpe_23_edge_cases() -> None:
    assert generate_cpe_23(None, "1.0") is None
    # No version provided defaults to wildcard '*'
    assert generate_cpe_23("nginx", None) == "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*"
    # Unknown generic product
    cpe = generate_cpe_23("CustomService", "1.2.3")
    assert cpe is not None
    assert "customservice" in cpe


# =====================================================================
# 2. Known Vulnerability & CVE Correlator Tests
# =====================================================================


def test_correlate_cves_regresshion() -> None:
    # OpenSSH 9.2p1 is vulnerable to CVE-2024-6387 (RegreSSHion)
    cves, findings = correlate_service_cves("ssh", "OpenSSH", "9.2p1", "192.168.1.1", 22)
    assert "CVE-2024-6387" in cves
    assert len(findings) == 1
    assert "RegreSSHion" in findings[0].title
    assert findings[0].severity == RiskSeverity.HIGH

    # OpenSSH 9.8p1 is patched
    cves_safe, findings_safe = correlate_service_cves("ssh", "OpenSSH", "9.8p1", "192.168.1.1", 22)
    assert "CVE-2024-6387" not in cves_safe
    assert len(findings_safe) == 0


def test_correlate_cves_apache_path_traversal() -> None:
    cves, findings = correlate_service_cves("http", "Apache", "2.4.49", "10.0.0.1", 80)
    assert "CVE-2021-41773" in cves
    assert len(findings) == 1
    assert findings[0].severity == RiskSeverity.CRITICAL


def test_correlate_cves_unauthenticated_redis() -> None:
    cves, findings = correlate_service_cves(
        "redis", "Redis", "7.0.0", "127.0.0.1", 6379, metadata={"unauthenticated_access": True}
    )
    assert "CWE-306" in cves
    assert len(findings) == 1
    assert "Unauthenticated Redis" in findings[0].title


def test_correlate_cves_smbv1_eternalblue() -> None:
    cves, findings = correlate_service_cves(
        "smb", "Samba", None, "10.0.0.5", 445, metadata={"smbv1_enabled": True}
    )
    assert "CVE-2017-0144" in cves
    assert len(findings) == 1
    assert "EternalBlue" in findings[0].title


def test_correlate_cves_rdp_no_nla() -> None:
    cves, findings = correlate_service_cves(
        "rdp", "Microsoft RDP", None, "192.168.1.50", 3389, metadata={"nla_supported": False}
    )
    assert "CVE-2019-0708" in cves
    assert len(findings) == 1
    assert "BlueKeep" in findings[0].description or "CVE-2019-0708" in findings[0].title


def test_correlate_cves_vsftpd_backdoor() -> None:
    cves, findings = correlate_service_cves("ftp", "vsftpd", "2.3.4", "10.10.10.3", 21)
    assert "CVE-2011-2523" in cves
    assert len(findings) == 1
    assert "Backdoored" in findings[0].title


# =====================================================================
# 3. Protocol Probe Unit Tests
# =====================================================================


@pytest.mark.asyncio
async def test_ssh_probe_success() -> None:
    probe = SshProbe()
    reader = AsyncMock()
    reader.readline.return_value = b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n"
    writer = MockStreamWriter()

    with patch.object(probe, "_safe_connect", return_value=(reader, writer)):
        res = await probe.probe("192.168.1.10", 22)

    assert res is not None
    assert res.matched is True
    assert res.service_name.lower() == "ssh"
    assert res.product == "OpenSSH"
    assert res.version == "9.6p1"
    assert res.os_family == "Linux (Ubuntu)"
    assert res.cpe == "cpe:2.3:a:openbsd:openssh:9.6p1:*:*:*:*:*:*:*"


@pytest.mark.asyncio
async def test_http_probe_success() -> None:
    probe = HttpProbe()
    reader = AsyncMock()
    http_response = (
        b"HTTP/1.1 200 OK\r\n"
        b"Server: nginx/1.24.0\r\n"
        b"X-Powered-By: PHP/8.2.0\r\n"
        b"Content-Type: text/html\r\n\r\n"
        b"<html><head><title>Secure Enterprise Portal</title></head><body>Welcome</body></html>"
    )
    reader.read.return_value = http_response
    writer = MockStreamWriter()

    with patch.object(probe, "_safe_connect", return_value=(reader, writer)):
        res = await probe.probe("127.0.0.1", 80)

    assert res is not None
    assert res.matched is True
    assert res.product == "nginx"
    assert res.version == "1.24.0"
    assert res.metadata.get("html_title") == "Secure Enterprise Portal"
    assert res.metadata.get("x_powered_by") == "PHP/8.2.0"
    assert res.cpe == "cpe:2.3:a:f5:nginx:1.24.0:*:*:*:*:*:*:*"


@pytest.mark.asyncio
async def test_mysql_probe_protocol_10() -> None:
    probe = MysqlProbe()
    reader = AsyncMock()
    # Packet: length (3 bytes), seq (1 byte), proto 10, version string null-terminated, thread id (4 bytes)
    version_bytes = b"8.0.36-0ubuntu0.22.04.1\x00"
    payload = b"\x0a" + version_bytes + b"\x01\x00\x00\x00" + b"\x00" * 30
    header = len(payload).to_bytes(3, "little") + b"\x00"
    reader.read.return_value = header + payload
    writer = MockStreamWriter()

    with patch.object(probe, "_safe_connect", return_value=(reader, writer)):
        res = await probe.probe("127.0.0.1", 3306)

    assert res is not None
    assert res.matched is True
    assert res.service_name.lower() == "mysql"
    assert res.product == "MySQL"
    assert res.version == "8.0.36"
    assert res.cpe == "cpe:2.3:a:oracle:mysql:8.0.36:*:*:*:*:*:*:*"


@pytest.mark.asyncio
async def test_postgres_probe_error_response() -> None:
    probe = PostgresProbe()
    reader = AsyncMock()
    # Mock error response from Postgres: 'E' + length (4 bytes) + 'SFATAL\x00' + 'C28P01\x00' + 'Mpassword required\x00' + '\x00'
    err_body = b"SFATAL\x00C28P01\x00Mpassword authentication failed for user postgres\x00\x00"
    err_packet = b"E" + (len(err_body) + 4).to_bytes(4, "big") + err_body
    reader.read.side_effect = [b"N", err_packet]
    writer = MockStreamWriter()

    with patch.object(probe, "_safe_connect", return_value=(reader, writer)):
        res = await probe.probe("127.0.0.1", 5432)

    assert res is not None
    assert res.matched is True
    assert res.service_name.lower() == "postgresql"
    assert res.product == "PostgreSQL"
    assert res.metadata.get("sqlstate") == "28P01"


@pytest.mark.asyncio
async def test_redis_probe_unauthenticated() -> None:
    probe = RedisProbe()
    reader = AsyncMock()
    info_resp = b"+PONG\r\n$45\r\nredis_version:7.2.4\r\nos:Linux 5.15.0\r\ntcp_port:6379\r\n\r\n"
    reader.read.return_value = info_resp
    writer = MockStreamWriter()

    with patch.object(probe, "_safe_connect", return_value=(reader, writer)):
        res = await probe.probe("127.0.0.1", 6379)

    assert res is not None
    assert res.matched is True
    assert res.service_name.lower() == "redis"
    assert res.product == "Redis"
    assert res.version == "7.2.4"
    assert res.metadata.get("unauthenticated_access") is True
    assert res.metadata.get("auth_required") is False


@pytest.mark.asyncio
async def test_smb_probe_smb2_dialect() -> None:
    probe = SmbProbe()
    reader = AsyncMock()
    # SMB2 header (64 bytes) + SMB2 Negotiate Response (SecurityMode=1, DialectRevision=0x0210)
    smb_header = b"\xfeSMB" + b"\x00" * 60
    neg_rsp = (
        (65).to_bytes(2, "little")  # StructureSize
        + (1).to_bytes(2, "little")  # SecurityMode (signing enabled)
        + (0x0210).to_bytes(2, "little")  # DialectRevision (SMB 2.1)
        + b"\x00" * 30
    )
    packet = smb_header + neg_rsp
    # 4-byte NetBIOS session header
    nb_header = len(packet).to_bytes(4, "big")
    reader.read.return_value = nb_header + packet
    writer = MockStreamWriter()

    with patch.object(probe, "_safe_connect", return_value=(reader, writer)):
        res = await probe.probe("192.168.1.100", 445)

    assert res is not None
    assert res.matched is True
    assert res.service_name in ("SMB", "microsoft-ds")
    assert res.metadata.get("dialect") == "SMB 2.1"
    assert res.metadata.get("signing_required") is False


@pytest.mark.asyncio
async def test_ftp_probe_vsftpd() -> None:
    probe = FtpProbe()
    reader = AsyncMock()
    reader.readline.side_effect = [
        b"220 (vsFTPd 2.3.4)\r\n",
        b"211-Features:\r\n",
        b" AUTH TLS\r\n",
        b"211 End\r\n",
    ]
    writer = MockStreamWriter()

    with patch.object(probe, "_safe_connect", return_value=(reader, writer)):
        res = await probe.probe("10.0.0.15", 21)

    assert res is not None
    assert res.matched is True
    assert res.product == "vsftpd"
    assert res.version == "2.3.4"
    assert res.metadata.get("auth_tls_supported") is True


@pytest.mark.asyncio
async def test_smtp_probe_postfix() -> None:
    probe = SmtpProbe()
    reader = AsyncMock()
    reader.readline.side_effect = [
        b"220 mail.secure.net ESMTP Postfix (Ubuntu)\r\n",
        b"250-mail.secure.net\r\n",
        b"250-STARTTLS\r\n",
        b"250-AUTH PLAIN LOGIN\r\n",
        b"250 8BITMIME\r\n",
    ]
    writer = MockStreamWriter()

    with patch.object(probe, "_safe_connect", return_value=(reader, writer)):
        res = await probe.probe("10.0.0.25", 25)

    assert res is not None
    assert res.matched is True
    assert res.service_name == "smtp"
    assert res.product == "Postfix"
    assert res.os_family == "Linux (Ubuntu)"
    assert res.metadata.get("starttls_supported") is True


@pytest.mark.asyncio
async def test_mongo_probe_op_msg() -> None:
    probe = MongoProbe()
    reader = AsyncMock()
    # Response header (16 bytes) + body containing isWritablePrimary and version 6.0.4
    body = b"\x00\x00\x00\x00\x00isWritablePrimary\x00\x01version\x006.0.4\x00"
    resp_len = 16 + len(body)
    header = resp_len.to_bytes(4, "little") + b"\x01\x00\x00\x00\x00\x00\x00\x00\xdd\x07\x00\x00"
    reader.read.side_effect = [header, body]
    writer = MockStreamWriter()

    with patch.object(probe, "_safe_connect", return_value=(reader, writer)):
        res = await probe.probe("127.0.0.1", 27017)

    assert res is not None
    assert res.matched is True
    assert res.service_name == "mongodb"
    assert res.product == "MongoDB"
    assert res.version == "6.0.4"


@pytest.mark.asyncio
async def test_rdp_probe_nla_negotiation() -> None:
    probe = RdpProbe()
    reader = AsyncMock()
    # TPKT (4 bytes) + X.224 CC (7 bytes) + RDP_NEG_RSP (8 bytes, selectedProtocol=2 [CredSSP/NLA])
    tpkt = b"\x03\x00\x00\x13"
    x224_cc = b"\x0e\xd0\x00\x00\x00\x00\x00"
    neg_rsp = b"\x02\x00\x08\x00\x02\x00\x00\x00"  # Type 2, len 8, proto 2 (HYBRID / NLA)
    reader.read.return_value = tpkt + x224_cc + neg_rsp
    writer = MockStreamWriter()

    with patch.object(probe, "_safe_connect", return_value=(reader, writer)):
        res = await probe.probe("192.168.1.200", 3389)

    assert res is not None
    assert res.matched is True
    assert res.product == "Microsoft Remote Desktop (RDP)"
    assert res.metadata.get("nla_supported") is True
    assert res.os_family == "Windows"


@pytest.mark.asyncio
async def test_vnc_probe_unauthenticated() -> None:
    probe = VncProbe()
    reader = AsyncMock()
    reader.read.side_effect = [
        b"RFB 003.008\n",  # RFB Greeting
        b"\x02",  # 2 security types offered
        b"\x01\x02",  # Type 1 (None) and Type 2 (VNC auth)
    ]
    writer = MockStreamWriter()

    with patch.object(probe, "_safe_connect", return_value=(reader, writer)):
        res = await probe.probe("192.168.1.150", 5900)

    assert res is not None
    assert res.matched is True
    assert res.service_name == "vnc"
    assert res.version == "RFB 3.8"
    assert res.metadata.get("unauthenticated_access") is True


@pytest.mark.asyncio
async def test_dns_probe_version_bind() -> None:
    probe = DnsProbe()
    reader = AsyncMock()
    # Response length prefix: 2 bytes
    body = (
        b"\x13\x37\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00\x009.18.18-0ubuntu0.22.04.1-Ubuntu\x00"
    )
    reader.read.side_effect = [
        len(body).to_bytes(2, "big"),
        body,
    ]
    writer = MockStreamWriter()

    with patch.object(probe, "_safe_connect", return_value=(reader, writer)):
        res = await probe.probe("8.8.8.8", 53)

    assert res is not None
    assert res.matched is True
    assert res.service_name == "dns"
    assert res.product == "ISC BIND"
    assert res.version is not None and "9.18.18" in res.version


# =====================================================================
# 4. Probe Registry & End-to-End Orchestrator Tests
# =====================================================================


def test_probe_registry_candidate_ordering() -> None:
    registry = get_default_probe_registry()
    candidates_22 = registry.get_candidate_probes(22)
    assert any(isinstance(p, SshProbe) for p in candidates_22)
    # SSH probe should come before fallback probes
    assert isinstance(candidates_22[0], SshProbe)

    candidates_445 = registry.get_candidate_probes(445)
    assert isinstance(candidates_445[0], SmbProbe)

    candidates_3389 = registry.get_candidate_probes(3389)
    assert isinstance(candidates_3389[0], RdpProbe)


@pytest.mark.asyncio
async def test_identify_service_with_cve_correlation() -> None:
    # Test identify_service hook into deep probes with mock SSH returning vulnerable 9.2p1
    probe = SshProbe()
    reader = AsyncMock()
    reader.readline.return_value = b"SSH-2.0-OpenSSH_9.2p1 Debian-5+deb12u3\r\n"
    writer = MockStreamWriter()

    with patch.object(probe, "_safe_connect", return_value=(reader, writer)):
        reg = ProbeRegistry()
        reg._probes = [probe]
        with patch("netspecter.scanner.banner.get_default_probe_registry", return_value=reg):
            service_info, findings = await identify_service_with_findings("192.168.1.55", 22)

    assert service_info.name.lower() == "ssh"
    assert service_info.product == "OpenSSH"
    assert service_info.version == "9.2p1"
    assert "CVE-2024-6387" in service_info.cves
    assert len(findings) == 1
    assert "RegreSSHion" in findings[0].title
    assert (
        "OpenSSH" in service_info.summary()
        and "v9.2p1" in service_info.summary()
        and "[1 CVEs]" in service_info.summary()
    )


def test_service_info_summary_formatting() -> None:
    srv = ServiceInfo(
        name="https",
        product="nginx",
        version="1.24.0",
        ssl_enabled=True,
        cves=["CVE-2023-44487"],
    )
    assert srv.summary() == "https nginx v1.24.0 (TLS/SSL) [1 CVEs]"
