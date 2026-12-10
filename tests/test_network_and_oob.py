"""
Compact verification tests for NetSpecter Network Protocol Auditors and Out-of-Band (OOB) Engine.
Focuses on protocol packet crafting, parser decoders, and local OOB callback correlation.
"""

import httpx
import pytest

from netspecter.audit.network.kerberos_auditor import (
    KerberosAsn1Builder,
    KerberosResponseParser,
)
from netspecter.audit.network.ldap_auditor import LdapAsn1Builder, LdapResponseParser
from netspecter.audit.network.models import NetworkAuditReport, SmbAuditFinding
from netspecter.audit.network.rdp_auditor import (
    PROTOCOL_HYBRID,
    PROTOCOL_SSL,
    RdpPacketBuilder,
    RdpResponseParser,
)
from netspecter.audit.network.smb_auditor import SmbPacketBuilder, SmbResponseParser
from netspecter.audit.network.snmp_auditor import SnmpAsn1Builder, SnmpResponseParser
from netspecter.oob.engine import AsyncOobEngine


def test_smb_packet_building_and_parsing() -> None:
    """Verifies low-level SMBv1 and SMBv2 negotiation builders and parsers."""
    # SMBv1 negotiate request
    smbv1_req = SmbPacketBuilder.build_smbv1_negotiate()
    assert smbv1_req.startswith(b"\x00")  # NetBIOS session prefix
    assert b"\xffSMB" in smbv1_req

    # SMBv2 negotiate request
    smbv2_req = SmbPacketBuilder.build_smbv2_negotiate([0x0202, 0x0210, 0x0300, 0x0311])
    assert b"\xfeSMB" in smbv2_req

    # Verify parser with dummy data
    res = SmbResponseParser.parse_negotiate_response(b"dummy")
    assert res["status"] == "MALFORMED"


def test_ldap_asn1_building_and_parsing() -> None:
    """Verifies ASN.1 BER encoding for LDAP anonymous bind and RootDSE search."""
    # Anonymous BindRequest
    bind_pdu = LdapAsn1Builder.build_anonymous_bind(msg_id=1)
    assert bind_pdu[0] == 0x30  # SEQUENCE
    assert b"\x60" in bind_pdu  # BindRequest opcode 0x60

    # RootDSE SearchRequest
    search_pdu = LdapAsn1Builder.build_root_dse_search(msg_id=2)
    assert search_pdu[0] == 0x30
    assert b"\x63" in search_pdu  # SearchRequest opcode 0x63

    # Parser
    bind_parsed = LdapResponseParser.parse_bind_response(
        b"\x30\x0c\x02\x01\x01\x61\x07\x0a\x01\x00\x04\x00\x04\x00"
    )
    assert bind_parsed["success"] is True


def test_kerberos_asn1_building_and_parsing() -> None:
    """Verifies Kerberos AS-REQ packet generation and response analysis."""
    as_req = KerberosAsn1Builder.build_as_req(username="administrator", realm="CORP.LOCAL")
    assert as_req[0] == 0x6A  # [APPLICATION 10] AS-REQ
    assert b"administrator" in as_req
    assert b"CORP.LOCAL" in as_req

    # Check mock AS-REP parsing (Tag 0x6B = APPLICATION 11)
    as_rep_mock = b"\x6b\x10" + b"\x00" * 16
    parsed = KerberosResponseParser.parse_response(as_rep_mock)
    assert parsed["msg_type"] == "AS-REP"
    assert parsed["is_roastable"] is True


def test_rdp_packet_building_and_parsing() -> None:
    """Verifies RDP TPKT / X.224 COTP connection request and negotiation parsing."""
    cr_pkt = RdpPacketBuilder.build_connection_request(
        requested_protocols=PROTOCOL_HYBRID | PROTOCOL_SSL
    )
    assert cr_pkt[0] == 0x03  # TPKT Version
    assert b"Cookie: mstshash=" in cr_pkt

    # Dummy response
    dummy = RdpResponseParser.parse_negotiation_response(b"\x03\x00\x00\x08\x02\xf0\x80")
    assert dummy["status"] in ("NOT_COTP_CC", "MALFORMED")


def test_snmp_asn1_building_and_parsing() -> None:
    """Verifies SNMP GetRequest ASN.1 BER builder."""
    get_req = SnmpAsn1Builder.build_get_request(
        community="public",
        oids=["1.3.6.1.2.1.1.1.0"],
        version=1,
    )
    assert get_req[0] == 0x30  # SEQUENCE
    assert b"public" in get_req
    assert b"\xa0" in get_req  # GetRequest-PDU

    parsed = SnmpResponseParser.parse_response(b"short")
    assert parsed["valid"] is False


def test_network_audit_report_web_findings_conversion() -> None:
    """Verifies that network audit findings cleanly convert into standardized WebFindings."""
    rep = NetworkAuditReport(target="192.168.1.50")
    rep.smb_findings.append(
        SmbAuditFinding(
            host="192.168.1.50",
            signing_required=False,
            ntlm_relay_vulnerable=True,
            null_session_allowed=True,
            accessible_shares=["IPC$", "Users"],
        )
    )
    findings = rep.to_web_findings()
    assert len(findings) == 2
    titles = [f.title for f in findings]
    assert any("SMB Signing Disabled" in t for t in titles)
    assert any("SMB Anonymous Null Session" in t for t in titles)


@pytest.mark.asyncio
async def test_local_oob_listener_and_engine() -> None:
    """Verifies LocalOobListener HTTP callback capture and AsyncOobEngine correlation."""
    # Find free port or use local port
    engine = AsyncOobEngine(
        mode="local",
        local_http_port=18888,
        local_dns_port=15353,
        poll_interval=0.2,
    )
    session = await engine.start()
    assert session is not None
    assert session.is_local is True

    try:
        # Generate token & payload
        token = engine.generate_token(prefix="test")
        payloads = engine.generate_payloads("blind_ssrf", token)
        assert len(payloads) > 0

        # Register probe
        engine.register_probe(
            token=token,
            vuln_type="blind_ssrf",
            endpoint="http://example.local/api/preview",
            parameter_name="url",
            payload_string=payloads[0],
        )

        # Trigger HTTP callback to the local listener
        callback_url = engine.get_callback_url(token)
        async with httpx.AsyncClient(timeout=2.0, trust_env=False) as client:
            resp = await client.get(callback_url)
            assert resp.status_code == 200

        # Wait for background poller to correlate
        verified_finding = await engine.wait_for_interaction(token, timeout=2.0)
        assert verified_finding is not None
        assert verified_finding.token == token
        assert verified_finding.vuln_type == "blind_ssrf"

        web_findings = engine.to_web_findings()
        assert len(web_findings) == 1
        assert "Blind Server-Side Request Forgery" in web_findings[0].title
    finally:
        await engine.stop()
