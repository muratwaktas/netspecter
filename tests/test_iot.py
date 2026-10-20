"""
Comprehensive Unit & Integration Tests for NetSpecter IoT, OT & Industrial Control Systems (ICS/SCADA) Security Suite.
Tests models, Modbus TCP, MQTT, BACnet/IP, CoAP, Siemens S7comm auditors, async engine, REST API, and CLI.
"""

from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock, MagicMock, patch
import pytest
from httpx import ASGITransport, AsyncClient
from typer.testing import CliRunner

from netspecter.cli.main import app as cli_app
from netspecter.core.models import RiskSeverity
from netspecter.dashboard.app import create_app
from netspecter.iot.bacnet import BacnetAuditor
from netspecter.iot.coap import CoapAuditor
from netspecter.iot.engine import AsyncIotAuditor
from netspecter.iot.modbus import ModbusAuditor
from netspecter.iot.models import (
    BacnetDeviceInfo,
    CoapDeviceInfo,
    IotDeviceType,
    IotFinding,
    IotProtocol,
    IotSecurityReport,
    ModbusDeviceInfo,
    MqttBrokerInfo,
    S7DeviceInfo,
)
from netspecter.iot.mqtt import MqttAuditor
from netspecter.iot.s7comm import S7commAuditor


# =============================================================================
# 1. Models & Metrics Tests
# =============================================================================

def test_iot_models_and_metrics():
    """Verify metrics calculation and finding aggregation."""
    finding_crit = IotFinding(
        target="192.168.1.100",
        port=502,
        protocol=IotProtocol.MODBUS_TCP,
        device_type=IotDeviceType.PLC,
        severity=RiskSeverity.CRITICAL,
        title="Modbus No Auth",
        description="Unauthenticated Modbus coil writing possible.",
        impact="Process disruption.",
        remediation="Deploy firewall or VPN.",
        cve_id="CVE-2022-9999",
    )
    finding_high = IotFinding(
        target="192.168.1.100",
        port=1883,
        protocol=IotProtocol.MQTT,
        device_type=IotDeviceType.IOT_BROKER,
        severity=RiskSeverity.HIGH,
        title="MQTT Anonymous Access",
        description="Anonymous client connect succeeded.",
        impact="Telemetry sniffing.",
        remediation="Require username/password authentication.",
    )
    finding_med = IotFinding(
        target="192.168.1.100",
        port=5683,
        protocol=IotProtocol.COAP,
        device_type=IotDeviceType.SMART_SENSOR,
        severity=RiskSeverity.MEDIUM,
        title="CoAP Resource Exposed",
        description="Exposed actuator endpoint.",
        impact="State inspection.",
        remediation="Enable DTLS.",
    )

    report = IotSecurityReport(
        target="192.168.1.100",
        detected_protocols=[IotProtocol.MODBUS_TCP, IotProtocol.MQTT],
        device_type=IotDeviceType.PLC,
        findings=[finding_crit, finding_high, finding_med],
    )
    report.calculate_metrics()

    assert report.total_findings == 3
    assert report.critical_count == 1
    assert report.high_count == 1
    assert report.medium_count == 1
    assert report.low_count == 0
    assert report.risk_score > 0.0

    web_finding = finding_crit.to_web_finding()
    assert web_finding.severity == "CRITICAL"
    assert "MODBUS" in web_finding.title


# =============================================================================
# 2. Modbus Auditor Tests
# =============================================================================

@pytest.mark.asyncio
async def test_modbus_auditor_mock():
    """Test Modbus probe with simulated socket reader and writer."""
    auditor = ModbusAuditor(timeout=1.0)

    mock_reader = AsyncMock()
    # Fake response for Read Device Identification (FC 43 / MEI 14)
    # Header: TxID(2), ProtoID(2), Len(2), Unit(1), FC(43), MEI(14), ReadDevID(1), Conf(0x81), More(0), Next(0), NumObj(1), ObjID(0), ObjLen(7), Value("Siemens")
    mock_fc43_resp = (
        b"\x00\x01\x00\x00\x00\x0f\x01\x2b\x0e\x01\x81\x00\x00\x01\x00\x07Siemens"
    )
    # Fake response for FC 03 (Holding Registers): TxID(2), Proto(2), Len(2), Unit(1), FC(3), ByteCount(2), Val(0x1234)
    mock_fc03_resp = b"\x00\x02\x00\x00\x00\x05\x01\x03\x02\x12\x34"
    # Fake response for FC 01 (Read Coils)
    mock_fc01_resp = b"\x00\x03\x00\x00\x00\x04\x01\x01\x01\x01"

    mock_reader.read = AsyncMock(side_effect=[mock_fc43_resp, mock_fc03_resp, mock_fc01_resp, b""])
    mock_writer = MagicMock()
    mock_writer.drain = AsyncMock()
    mock_writer.close = MagicMock()
    mock_writer.wait_closed = AsyncMock()

    with patch("asyncio.open_connection", return_value=(mock_reader, mock_writer)):
        profile, findings = await auditor.probe("127.0.0.1", port=502, unit_id=1)

        assert profile is not None
        assert profile.unit_id == 1
        assert profile.vendor_name == "Siemens"
        assert profile.allows_anonymous_read is True
        assert len(findings) > 0


# =============================================================================
# 3. MQTT Auditor Tests
# =============================================================================

@pytest.mark.asyncio
async def test_mqtt_auditor_mock():
    """Test MQTT probe with simulated broker response."""
    auditor = MqttAuditor(timeout=1.0)

    mock_reader = AsyncMock()
    # CONNACK packet: 0x20 0x02 0x00 0x00 (Connection Accepted)
    connack_packet = b"\x20\x02\x00\x00"
    # SUBACK packet: 0x90 0x03 0x00 0x01 0x00
    suback_packet = b"\x90\x03\x00\x01\x00"

    mock_reader.read = AsyncMock(side_effect=[connack_packet, suback_packet, b""])
    mock_writer = MagicMock()
    mock_writer.drain = AsyncMock()
    mock_writer.close = MagicMock()
    mock_writer.wait_closed = AsyncMock()

    with patch("asyncio.open_connection", return_value=(mock_reader, mock_writer)):
        profile, findings = await auditor.probe("127.0.0.1", port=1883)

        assert profile is not None
        assert profile.connected_cleanly is True
        assert profile.anonymous_access_allowed is True
        assert any(f.severity in (RiskSeverity.CRITICAL, RiskSeverity.HIGH) for f in findings)


# =============================================================================
# 4. BACnet Auditor Tests
# =============================================================================

def test_bacnet_parse_iam_response():
    """Test parsing BACnet I-Am datagram."""
    auditor = BacnetAuditor(timeout=1.0)

    # Simulated BACnet BVLC + NPDU + APDU I-Am response
    # BVLC Type: 0x81 (BACnet/IP), Function: 0x0a (Original-Unicast-NPDU), Length: 17
    # NPDU: 0x01 (Version), 0x00 (Control)
    # APDU: 0x10 (Unconfirmed-REQ), 0x00 (I-Am) + ObjectIdentifier + MaxAPDU + Segmentation + VendorID(7 = Johnson Controls)
    fake_iam = (
        b"\x81\x0a\x00\x13\x01\x00\x10\x00"
        b"\xc4\x02\x00\x00\x64"  # Device ID 100 (5 bytes)
        b"\x21\x04"              # Max APDU (2 bytes)
        b"\x91"                  # Segmentation (1 byte)
        b"\x21\x00\x07"          # Vendor tag (1 byte) + Vendor ID 7 (2 bytes)
    )
    info = auditor.parse_iam_response(fake_iam)
    assert info.device_instance_id == 100
    assert info.vendor_id == 7
    assert "Johnson Controls" in (info.vendor_name or "")


# =============================================================================
# 5. CoAP Auditor Tests
# =============================================================================

def test_coap_parse_link_format():
    """Test parsing CoAP /.well-known/core payload."""
    payload = '</sensors/temp>;rt="temperature",</actuators/relay>;rt="switch";if="actuator"'
    resources = CoapAuditor.parse_link_format(payload)
    assert "/sensors/temp" in resources
    assert "/actuators/relay" in resources


# =============================================================================
# 6. Siemens S7comm Auditor Tests
# =============================================================================

@pytest.mark.asyncio
async def test_s7comm_auditor_mock():
    """Test S7comm probe with simulated COTP and S7 PDU responses."""
    auditor = S7commAuditor(timeout=1.0)

    mock_reader = AsyncMock()
    # COTP Connection Confirm (0xD0)
    cotp_cc = b"\x03\x00\x00\x16\x11\xd0\x00\x01\x00\x02\x00\xc0\x01\x09\xc1\x02\x01\x00\xc2\x02\x01\x02"
    # S7 Setup Communication Ack
    s7_ack = (
        b"\x03\x00\x00\x25\x02\xf0\x80\x32\x03\x00\x00\x00\x01\x00\x08\x00\x00\x00\x00\xf0\x00\x00\x01\x00\x01\x01\xe0"
        b"  6ES7 315-2EH14-0AB0 Siemens S7-300  "
    )

    mock_reader.read = AsyncMock(side_effect=[cotp_cc, s7_ack, b""])
    mock_writer = MagicMock()
    mock_writer.drain = AsyncMock()
    mock_writer.close = MagicMock()
    mock_writer.wait_closed = AsyncMock()

    with patch("asyncio.open_connection", return_value=(mock_reader, mock_writer)):
        profile, findings = await auditor.probe("127.0.0.1", port=102, rack=0, slot=2)

        assert profile is not None
        assert profile.allows_unauthenticated_s7comm is True
        assert "6ES7" in profile.module_type
        assert len(findings) > 0


# =============================================================================
# 7. Async Engine Tests
# =============================================================================

@pytest.mark.asyncio
async def test_async_iot_engine():
    """Test AsyncIotAuditor aggregating all protocols concurrently."""
    engine = AsyncIotAuditor(timeout=1.0)

    fake_modbus = ModbusDeviceInfo(unit_id=1, vendor_name="WAGO")
    fake_findings = [
        IotFinding(
            target="10.0.0.50",
            port=502,
            protocol=IotProtocol.MODBUS_TCP,
            device_type=IotDeviceType.PLC,
            severity=RiskSeverity.CRITICAL,
            title="Unauthenticated Modbus",
            description="Testing",
            impact="Impact",
            remediation="Remediation",
        )
    ]

    with (
        patch.object(ModbusAuditor, "probe", return_value=(fake_modbus, fake_findings)),
        patch.object(MqttAuditor, "probe", return_value=(None, [])),
        patch.object(BacnetAuditor, "probe", return_value=(None, [])),
        patch.object(CoapAuditor, "probe", return_value=(None, [])),
        patch.object(S7commAuditor, "probe", return_value=(None, [])),
    ):
        report = await engine.audit_target("10.0.0.50")

        assert report.target == "10.0.0.50"
        assert IotProtocol.MODBUS_TCP in report.detected_protocols
        assert report.device_type == IotDeviceType.PLC
        assert report.total_findings == 1
        assert report.critical_count == 1


# =============================================================================
# 8. REST API Routes Tests
# =============================================================================

@pytest.fixture
def app():
    return create_app()


@pytest.fixture
async def client(app):
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as c:
        yield c


@pytest.mark.asyncio
async def test_iot_api_scan(client):
    """Test POST /api/iot/scan endpoint."""
    fake_report = IotSecurityReport(
        target="10.0.0.1",
        detected_protocols=[IotProtocol.S7COMM],
        device_type=IotDeviceType.PLC,
        s7=S7DeviceInfo(module_type="S7-1200", allows_unauthenticated_s7comm=True),
        findings=[],
    )
    fake_report.calculate_metrics()

    with patch.object(AsyncIotAuditor, "audit_target", return_value=fake_report):
        resp = await client.post("/api/iot/scan", json={"target": "10.0.0.1", "timeout": 2.0})
        assert resp.status_code == 200
        data = resp.json()
        assert data["target"] == "10.0.0.1"
        assert data["device_type"] == "Programmable Logic Controller (PLC)"
        assert "s7comm" in data["detected_protocols"]


@pytest.mark.asyncio
async def test_iot_api_modbus(client):
    """Test POST /api/iot/modbus endpoint."""
    fake_modbus = ModbusDeviceInfo(unit_id=1, vendor_name="Schneider Electric")
    with patch.object(ModbusAuditor, "probe", return_value=(fake_modbus, [])):
        resp = await client.post("/api/iot/modbus", json={"target": "192.168.1.5", "port": 502, "unit_id": 1})
        assert resp.status_code == 200
        data = resp.json()
        assert data["target"] == "192.168.1.5"
        assert data["modbus"]["vendor_name"] == "Schneider Electric"


# =============================================================================
# 9. CLI Command Tests
# =============================================================================

def test_cli_iot_help():
    """Verify `netspecter iot --help` output."""
    runner = CliRunner()
    result = runner.invoke(cli_app, ["iot", "--help"])
    assert result.exit_code == 0
    assert "IoT, OT & Industrial Control Systems" in result.output
    assert "scan" in result.output
    assert "modbus" in result.output
    assert "mqtt" in result.output
    assert "s7" in result.output


def test_cli_iot_scan_mock():
    """Test `netspecter iot scan` with mocked async audit."""
    fake_report = IotSecurityReport(
        target="192.168.1.10",
        detected_protocols=[IotProtocol.MQTT],
        device_type=IotDeviceType.IOT_BROKER,
        mqtt=MqttBrokerInfo(port=1883, connected_cleanly=True, anonymous_access_allowed=True),
        findings=[
            IotFinding(
                target="192.168.1.10",
                port=1883,
                protocol=IotProtocol.MQTT,
                device_type=IotDeviceType.IOT_BROKER,
                severity=RiskSeverity.HIGH,
                title="Anonymous MQTT Broker Access",
                description="Broker allows open access without credentials.",
                impact="Sniffing telemetry.",
                remediation="Require credentials.",
            )
        ],
    )
    fake_report.calculate_metrics()

    runner = CliRunner()
    with patch.object(AsyncIotAuditor, "audit_target", return_value=fake_report):
        result = runner.invoke(cli_app, ["iot", "scan", "192.168.1.10"])
        assert result.exit_code == 0
        assert "192.168.1.10" in result.output
        assert "Anonymous MQTT" in result.output
