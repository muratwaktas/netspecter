"""
NetSpecter IoT, OT & Industrial Control Systems (ICS/SCADA) Data Models.
"""

from __future__ import annotations

from datetime import UTC, datetime
from enum import Enum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

from netspecter.core.models import RiskSeverity, WebFinding


class IotProtocol(str, Enum):
    """Supported IoT, OT, and Industrial Control protocols."""

    MODBUS_TCP = "modbus"
    MQTT = "mqtt"
    BACNET_IP = "bacnet"
    COAP = "coap"
    S7COMM = "s7comm"
    DNP3 = "dnp3"
    UNKNOWN = "unknown"


class IotDeviceType(str, Enum):
    """Operational Technology / IoT asset classification."""

    PLC = "Programmable Logic Controller (PLC)"
    RTU = "Remote Terminal Unit (RTU)"
    SCADA_SERVER = "SCADA Host / HMI"
    SMART_BUILDING_CONTROLLER = "Building Automation Controller (BMS)"
    IOT_BROKER = "IoT Telemetry Message Broker"
    SMART_SENSOR = "Connected Sensor / Actuator Node"
    ENERGY_METER = "Smart Grid / Energy Substation Device"
    UNKNOWN = "Generic IoT / Embedded Device"


class ModbusDeviceInfo(BaseModel):
    """Modbus TCP Device Identification & Register Audit."""

    model_config = ConfigDict(extra="allow")

    unit_id: int = 1
    vendor_name: str | None = None
    product_code: str | None = None
    revision_number: str | None = None
    device_name: str | None = None
    model_name: str | None = None
    user_application_name: str | None = None
    allows_anonymous_read: bool = False
    allows_anonymous_write: bool = False
    accessible_coils: list[int] = Field(default_factory=list)
    accessible_registers: list[int] = Field(default_factory=list)


class MqttBrokerInfo(BaseModel):
    """MQTT Broker Exposure & Telemetry Leak Info."""

    model_config = ConfigDict(extra="allow")

    port: int = 1883
    is_tls: bool = False
    anonymous_access_allowed: bool = False
    connected_cleanly: bool = False
    broker_version: str | None = None
    intercepted_topics: list[str] = Field(default_factory=list)
    sample_payloads: dict[str, str] = Field(default_factory=dict)
    sys_topic_accessible: bool = False


class BacnetDeviceInfo(BaseModel):
    """BACnet/IP Building Automation Controller Info."""

    model_config = ConfigDict(extra="allow")

    port: int = 47808
    device_instance_id: int | None = None
    vendor_id: int | None = None
    vendor_name: str | None = None
    model_number: str | None = None
    firmware_revision: str | None = None
    object_name: str | None = None
    location: str | None = None
    unauthenticated_control_risk: bool = False


class CoapDeviceInfo(BaseModel):
    """Constrained Application Protocol (CoAP) Exposure Info."""

    model_config = ConfigDict(extra="allow")

    port: int = 5683
    is_dtls: bool = False
    discovered_resources: list[str] = Field(default_factory=list)
    exposed_actuators: list[str] = Field(default_factory=list)
    sample_responses: dict[str, str] = Field(default_factory=dict)


class S7DeviceInfo(BaseModel):
    """Siemens S7 Industrial Controller Info."""

    model_config = ConfigDict(extra="allow")

    port: int = 102
    module_type: str | None = None
    hardware_version: str | None = None
    firmware_version: str | None = None
    system_name: str | None = None
    plc_mode: str | None = None  # RUN, STOP, ERROR
    allows_unauthenticated_s7comm: bool = False


class IotFinding(BaseModel):
    """Granular vulnerability or insecure exposure identified on an IoT/OT asset."""

    model_config = ConfigDict(extra="allow")

    id: str = Field(default_factory=lambda: f"IOT-{uuid4().hex[:8].upper()}")
    target: str
    port: int
    protocol: IotProtocol
    device_type: IotDeviceType = IotDeviceType.UNKNOWN
    severity: RiskSeverity = RiskSeverity.HIGH
    title: str
    description: str
    impact: str
    remediation: str
    evidence: dict[str, Any] = Field(default_factory=dict)
    cve_id: str | None = None
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))

    def to_web_finding(self) -> WebFinding:
        """Convert to NetSpecter WebFinding for uniform pipeline ingestion."""
        return WebFinding(
            id=self.id,
            url=f"{self.protocol.value}://{self.target}:{self.port}",
            endpoint=f":{self.port}/{self.protocol.value}",
            severity=self.severity.value,
            title=f"[{self.protocol.value.upper()}] {self.title}",
            description=self.description,
            impact=self.impact,
            remediation=self.remediation,
            cve_id=self.cve_id,
            evidence=str(self.evidence),
            owasp_tag="A06:2021-Vulnerable and Outdated Components",
        )


class IotSecurityReport(BaseModel):
    """Aggregated assessment results across OT, ICS, and IoT infrastructure."""

    model_config = ConfigDict(extra="allow")

    target: str
    scanned_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    duration_seconds: float = 0.0
    detected_protocols: list[IotProtocol] = Field(default_factory=list)
    device_type: IotDeviceType = IotDeviceType.UNKNOWN
    modbus: ModbusDeviceInfo | None = None
    mqtt: MqttBrokerInfo | None = None
    bacnet: BacnetDeviceInfo | None = None
    coap: CoapDeviceInfo | None = None
    s7: S7DeviceInfo | None = None
    findings: list[IotFinding] = Field(default_factory=list)
    total_findings: int = 0
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
    risk_score: float = 0.0  # 0.0 - 10.0

    def calculate_metrics(self) -> None:
        """Calculate finding counts and overall OT cyber risk score."""
        self.total_findings = len(self.findings)
        self.critical_count = sum(1 for f in self.findings if f.severity == RiskSeverity.CRITICAL)
        self.high_count = sum(1 for f in self.findings if f.severity == RiskSeverity.HIGH)
        self.medium_count = sum(1 for f in self.findings if f.severity == RiskSeverity.MEDIUM)
        self.low_count = sum(1 for f in self.findings if f.severity == RiskSeverity.LOW)

        score = (
            self.critical_count * 3.5
            + self.high_count * 2.0
            + self.medium_count * 1.0
            + self.low_count * 0.3
        )
        self.risk_score = min(round(score, 1), 10.0)
