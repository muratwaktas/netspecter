"""
NetSpecter FastAPI Routes: IoT, OT & Industrial Control Systems (ICS/SCADA) Security Suite.
"""

from __future__ import annotations

from typing import Any, Optional
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from netspecter.iot.bacnet import BacnetAuditor
from netspecter.iot.coap import CoapAuditor
from netspecter.iot.engine import AsyncIotAuditor
from netspecter.iot.modbus import ModbusAuditor
from netspecter.iot.models import (
    IotDeviceType,
    IotProtocol,
    IotSecurityReport,
)
from netspecter.iot.mqtt import MqttAuditor
from netspecter.iot.s7comm import S7commAuditor

router = APIRouter(prefix="/api/iot", tags=["IoT, OT & Industrial Control Systems (ICS)"])


class IotScanRequest(BaseModel):
    target: str = Field(..., description="Target IP or hostname (PLC, SCADA, IoT Gateway, BMS)")
    timeout: float = Field(3.5, ge=1.0, le=10.0, description="Probe timeout in seconds")


class ModbusProbeRequest(BaseModel):
    target: str = Field(..., description="Modbus PLC IP or hostname")
    port: int = Field(502, ge=1, le=65535, description="Modbus TCP port")
    unit_id: int = Field(1, ge=0, le=255, description="Modbus slave unit ID")


class MqttProbeRequest(BaseModel):
    target: str = Field(..., description="MQTT broker IP or hostname")
    port: int = Field(1883, ge=1, le=65535, description="MQTT broker port")
    use_tls: bool = Field(False, description="Connect using TLS")


class BacnetProbeRequest(BaseModel):
    target: str = Field(..., description="BACnet/IP controller IP")
    port: int = Field(47808, ge=1, le=65535, description="BACnet UDP port")


class CoapProbeRequest(BaseModel):
    target: str = Field(..., description="CoAP IoT node IP")
    port: int = Field(5683, ge=1, le=65535, description="CoAP UDP port")


class S7ProbeRequest(BaseModel):
    target: str = Field(..., description="Siemens S7 PLC IP")
    port: int = Field(102, ge=1, le=65535, description="ISO-on-TCP port")
    rack: int = Field(0, ge=0, le=7, description="CPU Rack")
    slot: int = Field(2, ge=0, le=31, description="CPU Slot")


@router.post("/scan", response_model=IotSecurityReport)
async def audit_iot_infrastructure(payload: IotScanRequest) -> IotSecurityReport:
    """Execute concurrent discovery across Modbus, MQTT, BACnet, CoAP, and Siemens S7."""
    if not payload.target:
        raise HTTPException(status_code=400, detail="Target IP or hostname must be specified.")

    auditor = AsyncIotAuditor(timeout=payload.timeout)
    report = await auditor.audit_target(payload.target)
    return report


@router.post("/modbus", response_model=IotSecurityReport)
async def audit_modbus(payload: ModbusProbeRequest) -> IotSecurityReport:
    """Audit single Modbus TCP controller."""
    auditor = ModbusAuditor(timeout=3.0)
    info, findings = await auditor.probe(payload.target, port=payload.port, unit_id=payload.unit_id)

    report = IotSecurityReport(
        target=payload.target,
        detected_protocols=[IotProtocol.MODBUS_TCP] if info else [],
        device_type=IotDeviceType.PLC if info else IotDeviceType.UNKNOWN,
        modbus=info,
        findings=findings,
    )
    report.calculate_metrics()
    return report


@router.post("/mqtt", response_model=IotSecurityReport)
async def audit_mqtt(payload: MqttProbeRequest) -> IotSecurityReport:
    """Audit single MQTT broker."""
    auditor = MqttAuditor(timeout=3.5)
    info, findings = await auditor.probe(payload.target, port=payload.port, use_tls=payload.use_tls)

    report = IotSecurityReport(
        target=payload.target,
        detected_protocols=[IotProtocol.MQTT] if (info and info.connected_cleanly) else [],
        device_type=IotDeviceType.IOT_BROKER if info else IotDeviceType.UNKNOWN,
        mqtt=info,
        findings=findings,
    )
    report.calculate_metrics()
    return report


@router.post("/bacnet", response_model=IotSecurityReport)
async def audit_bacnet(payload: BacnetProbeRequest) -> IotSecurityReport:
    """Audit single BACnet/IP building automation controller."""
    auditor = BacnetAuditor(timeout=3.0)
    info, findings = await auditor.probe(payload.target, port=payload.port)

    report = IotSecurityReport(
        target=payload.target,
        detected_protocols=[IotProtocol.BACNET_IP] if info else [],
        device_type=IotDeviceType.SMART_BUILDING_CONTROLLER if info else IotDeviceType.UNKNOWN,
        bacnet=info,
        findings=findings,
    )
    report.calculate_metrics()
    return report


@router.post("/coap", response_model=IotSecurityReport)
async def audit_coap(payload: CoapProbeRequest) -> IotSecurityReport:
    """Audit single CoAP IoT node."""
    auditor = CoapAuditor(timeout=3.0)
    info, findings = await auditor.probe(payload.target, port=payload.port)

    report = IotSecurityReport(
        target=payload.target,
        detected_protocols=[IotProtocol.COAP] if info else [],
        device_type=IotDeviceType.SMART_SENSOR if info else IotDeviceType.UNKNOWN,
        coap=info,
        findings=findings,
    )
    report.calculate_metrics()
    return report


@router.post("/s7", response_model=IotSecurityReport)
async def audit_s7(payload: S7ProbeRequest) -> IotSecurityReport:
    """Audit single Siemens S7 PLC."""
    auditor = S7commAuditor(timeout=3.5)
    info, findings = await auditor.probe(payload.target, port=payload.port, rack=payload.rack, slot=payload.slot)

    report = IotSecurityReport(
        target=payload.target,
        detected_protocols=[IotProtocol.S7COMM] if info else [],
        device_type=IotDeviceType.PLC if info else IotDeviceType.UNKNOWN,
        s7=info,
        findings=findings,
    )
    report.calculate_metrics()
    return report
