"""
NetSpecter CLI Commands: IoT, OT & Industrial Control Systems (ICS/SCADA) Security Suite.
"""

from __future__ import annotations

import asyncio
from typing import Annotated

import typer

from netspecter.cli.ui import console, render_iot_report_table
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

iot_app = typer.Typer(
    name="iot",
    help="IoT, OT & Industrial Control Systems (ICS/SCADA, Modbus, MQTT, BACnet, CoAP, S7comm) Security Suite.",
    no_args_is_help=True,
)


@iot_app.command(name="scan")
def scan_command(
    target: Annotated[
        str, typer.Argument(help="Target IP or hostname (PLC, RTU, IoT broker, or BMS controller)")
    ],
    timeout: Annotated[
        float, typer.Option("--timeout", "-t", help="Network socket probe timeout in seconds")
    ] = 3.5,
    json_output: Annotated[bool, typer.Option("--json", help="Output raw JSON format")] = False,
) -> None:
    """Execute comprehensive multi-protocol audit across Modbus, MQTT, BACnet, CoAP, and Siemens S7."""
    with console.status(
        f"[bold cyan]Auditing industrial OT/IoT exposure for {target}...[/bold cyan]"
    ):
        auditor = AsyncIotAuditor(timeout=timeout)
        report: IotSecurityReport = asyncio.run(auditor.audit_target(target))

    if json_output:
        console.print_json(report.model_dump_json(indent=2))
    else:
        render_iot_report_table(report)


@iot_app.command(name="modbus")
def modbus_command(
    target: Annotated[str, typer.Argument(help="Modbus TCP PLC IP or hostname")],
    port: Annotated[int, typer.Option("--port", "-p", help="Modbus TCP port")] = 502,
    unit_id: Annotated[int, typer.Option("--unit-id", "-u", help="Modbus slave unit ID")] = 1,
    timeout: Annotated[float, typer.Option("--timeout", "-t", help="Socket timeout")] = 3.0,
    json_output: Annotated[bool, typer.Option("--json", help="Output raw JSON format")] = False,
) -> None:
    """Audit Modbus TCP industrial controllers for unauthenticated read/write access."""
    with console.status(f"[bold yellow]Probing Modbus TCP PLC at {target}:{port}...[/bold yellow]"):
        auditor = ModbusAuditor(timeout=timeout)
        info, findings = asyncio.run(auditor.probe(target, port=port, unit_id=unit_id))

    report = IotSecurityReport(
        target=target,
        detected_protocols=[IotProtocol.MODBUS_TCP] if info else [],
        device_type=IotDeviceType.PLC if info else IotDeviceType.UNKNOWN,
        modbus=info,
        findings=findings,
    )
    report.calculate_metrics()

    if json_output:
        console.print_json(report.model_dump_json(indent=2))
    else:
        render_iot_report_table(report)


@iot_app.command(name="mqtt")
def mqtt_command(
    target: Annotated[str, typer.Argument(help="MQTT broker IP or hostname")],
    port: Annotated[
        int, typer.Option("--port", "-p", help="MQTT port (1883 for TCP, 8883 for TLS)")
    ] = 1883,
    tls: Annotated[bool, typer.Option("--tls", help="Use TLS encryption")] = False,
    timeout: Annotated[float, typer.Option("--timeout", "-t", help="Socket timeout")] = 3.5,
    json_output: Annotated[bool, typer.Option("--json", help="Output raw JSON format")] = False,
) -> None:
    """Audit MQTT message brokers for anonymous login and wildcard (#) topic leakage."""
    with console.status(
        f"[bold green]Probing MQTT broker at {target}:{port} (TLS={tls})...[/bold green]"
    ):
        auditor = MqttAuditor(timeout=timeout)
        info, findings = asyncio.run(auditor.probe(target, port=port, use_tls=tls))

    report = IotSecurityReport(
        target=target,
        detected_protocols=[IotProtocol.MQTT] if (info and info.connected_cleanly) else [],
        device_type=IotDeviceType.IOT_BROKER if info else IotDeviceType.UNKNOWN,
        mqtt=info,
        findings=findings,
    )
    report.calculate_metrics()

    if json_output:
        console.print_json(report.model_dump_json(indent=2))
    else:
        render_iot_report_table(report)


@iot_app.command(name="bacnet")
def bacnet_command(
    target: Annotated[str, typer.Argument(help="BACnet/IP BMS / HVAC controller IP")],
    port: Annotated[int, typer.Option("--port", "-p", help="BACnet UDP port")] = 47808,
    timeout: Annotated[float, typer.Option("--timeout", "-t", help="UDP timeout")] = 3.0,
    json_output: Annotated[bool, typer.Option("--json", help="Output raw JSON format")] = False,
) -> None:
    """Audit BACnet/IP building automation and HVAC controllers via Who-Is unicast."""
    with console.status(
        f"[bold magenta]Probing BACnet/IP controller at {target}:{port}...[/bold magenta]"
    ):
        auditor = BacnetAuditor(timeout=timeout)
        info, findings = asyncio.run(auditor.probe(target, port=port))

    report = IotSecurityReport(
        target=target,
        detected_protocols=[IotProtocol.BACNET_IP] if info else [],
        device_type=IotDeviceType.SMART_BUILDING_CONTROLLER if info else IotDeviceType.UNKNOWN,
        bacnet=info,
        findings=findings,
    )
    report.calculate_metrics()

    if json_output:
        console.print_json(report.model_dump_json(indent=2))
    else:
        render_iot_report_table(report)


@iot_app.command(name="coap")
def coap_command(
    target: Annotated[str, typer.Argument(help="CoAP IoT node IP or hostname")],
    port: Annotated[int, typer.Option("--port", "-p", help="CoAP UDP port")] = 5683,
    timeout: Annotated[float, typer.Option("--timeout", "-t", help="UDP timeout")] = 3.0,
    json_output: Annotated[bool, typer.Option("--json", help="Output raw JSON format")] = False,
) -> None:
    """Audit CoAP IoT nodes for unauthenticated endpoint discovery (/.well-known/core)."""
    with console.status(f"[bold blue]Probing CoAP IoT node at {target}:{port}...[/bold blue]"):
        auditor = CoapAuditor(timeout=timeout)
        info, findings = asyncio.run(auditor.probe(target, port=port))

    report = IotSecurityReport(
        target=target,
        detected_protocols=[IotProtocol.COAP] if info else [],
        device_type=IotDeviceType.SMART_SENSOR if info else IotDeviceType.UNKNOWN,
        coap=info,
        findings=findings,
    )
    report.calculate_metrics()

    if json_output:
        console.print_json(report.model_dump_json(indent=2))
    else:
        render_iot_report_table(report)


@iot_app.command(name="s7")
def s7_command(
    target: Annotated[str, typer.Argument(help="Siemens S7 PLC IP or hostname")],
    port: Annotated[int, typer.Option("--port", "-p", help="ISO-on-TCP port")] = 102,
    rack: Annotated[int, typer.Option("--rack", "-r", help="CPU Rack")] = 0,
    slot: Annotated[int, typer.Option("--slot", "-s", help="CPU Slot")] = 2,
    timeout: Annotated[float, typer.Option("--timeout", "-t", help="Socket timeout")] = 3.5,
    json_output: Annotated[bool, typer.Option("--json", help="Output raw JSON format")] = False,
) -> None:
    """Audit Siemens S7 industrial PLCs over S7comm / ISO-on-TCP."""
    with console.status(
        f"[bold cyan]Probing Siemens S7 PLC at {target}:{port} (Rack {rack}, Slot {slot})...[/bold cyan]"
    ):
        auditor = S7commAuditor(timeout=timeout)
        info, findings = asyncio.run(auditor.probe(target, port=port, rack=rack, slot=slot))

    report = IotSecurityReport(
        target=target,
        detected_protocols=[IotProtocol.S7COMM] if info else [],
        device_type=IotDeviceType.PLC if info else IotDeviceType.UNKNOWN,
        s7=info,
        findings=findings,
    )
    report.calculate_metrics()

    if json_output:
        console.print_json(report.model_dump_json(indent=2))
    else:
        render_iot_report_table(report)
