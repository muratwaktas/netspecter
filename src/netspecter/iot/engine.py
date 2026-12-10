"""
NetSpecter Unified IoT, OT & Industrial Control Systems (ICS/SCADA) Audit Engine.
Orchestrates concurrent probes across Modbus TCP, MQTT, BACnet/IP, CoAP, and Siemens S7comm.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Sequence
from typing import Any

from netspecter.iot.bacnet import BacnetAuditor
from netspecter.iot.coap import CoapAuditor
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

logger = logging.getLogger(__name__)


class AsyncIotAuditor:
    """Comprehensive OT, ICS and IoT Infrastructure Auditor."""

    def __init__(self, timeout: float = 3.5) -> None:
        self.timeout = timeout
        self.modbus_auditor = ModbusAuditor(timeout=timeout)
        self.mqtt_auditor = MqttAuditor(timeout=timeout)
        self.bacnet_auditor = BacnetAuditor(timeout=timeout)
        self.coap_auditor = CoapAuditor(timeout=timeout)
        self.s7_auditor = S7commAuditor(timeout=timeout)

    async def audit_target(
        self,
        target: str,
        protocols: Sequence[IotProtocol] | None = None,
        modbus_port: int = 502,
        mqtt_port: int = 1883,
        mqtt_tls_port: int = 8883,
        bacnet_port: int = 47808,
        coap_port: int = 5683,
        s7_port: int = 102,
    ) -> IotSecurityReport:
        """
        Execute comprehensive security assessment against target host across all active OT/IoT protocols.
        """
        start_time = time.perf_counter()
        report = IotSecurityReport(target=target)

        active_protos = (
            set(protocols)
            if protocols
            else {
                IotProtocol.MODBUS_TCP,
                IotProtocol.MQTT,
                IotProtocol.BACNET_IP,
                IotProtocol.COAP,
                IotProtocol.S7COMM,
            }
        )

        tasks: list[tuple[str, Any]] = []

        if IotProtocol.MODBUS_TCP in active_protos:
            tasks.append(("modbus", self.modbus_auditor.probe(target, port=modbus_port)))

        if IotProtocol.MQTT in active_protos:
            tasks.append(
                ("mqtt_plain", self.mqtt_auditor.probe(target, port=mqtt_port, use_tls=False))
            )
            tasks.append(
                ("mqtt_tls", self.mqtt_auditor.probe(target, port=mqtt_tls_port, use_tls=True))
            )

        if IotProtocol.BACNET_IP in active_protos:
            tasks.append(("bacnet", self.bacnet_auditor.probe(target, port=bacnet_port)))

        if IotProtocol.COAP in active_protos:
            tasks.append(("coap", self.coap_auditor.probe(target, port=coap_port)))

        if IotProtocol.S7COMM in active_protos:
            tasks.append(("s7comm", self.s7_auditor.probe(target, port=s7_port)))

        # Run all protocol probes concurrently
        results = await asyncio.gather(*(t[1] for t in tasks), return_exceptions=True)

        all_findings: list[IotFinding] = []

        for (proto_name, _), res in zip(tasks, results, strict=False):
            if isinstance(res, BaseException):
                logger.debug("Protocol %s probe on %s failed: %s", proto_name, target, res)
                continue

            info, findings = res
            all_findings.extend(findings)

            if proto_name == "modbus" and isinstance(info, ModbusDeviceInfo):
                report.modbus = info
                report.detected_protocols.append(IotProtocol.MODBUS_TCP)
                report.device_type = IotDeviceType.PLC

            elif (
                proto_name in ("mqtt_plain", "mqtt_tls")
                and isinstance(info, MqttBrokerInfo)
                and info.connected_cleanly
            ):
                report.mqtt = info
                if IotProtocol.MQTT not in report.detected_protocols:
                    report.detected_protocols.append(IotProtocol.MQTT)
                report.device_type = IotDeviceType.IOT_BROKER

            elif proto_name == "bacnet" and isinstance(info, BacnetDeviceInfo):
                report.bacnet = info
                report.detected_protocols.append(IotProtocol.BACNET_IP)
                report.device_type = IotDeviceType.SMART_BUILDING_CONTROLLER

            elif proto_name == "coap" and isinstance(info, CoapDeviceInfo):
                report.coap = info
                report.detected_protocols.append(IotProtocol.COAP)
                report.device_type = IotDeviceType.SMART_SENSOR

            elif proto_name == "s7comm" and isinstance(info, S7DeviceInfo):
                report.s7 = info
                report.detected_protocols.append(IotProtocol.S7COMM)
                report.device_type = IotDeviceType.PLC

        report.findings = all_findings
        report.duration_seconds = round(time.perf_counter() - start_time, 2)
        report.calculate_metrics()

        return report
