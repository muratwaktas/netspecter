"""
NetSpecter MQTT IoT Telemetry & Broker Security Auditor.
Probes Port 1883 (TCP) and 8883 (TLS) for anonymous broker authentication,
wildcard topic snooping (#), and cleartext industrial sensor leakage.
"""

from __future__ import annotations

import asyncio
import logging
import ssl

from netspecter.core.models import RiskSeverity
from netspecter.iot.models import (
    IotDeviceType,
    IotFinding,
    IotProtocol,
    MqttBrokerInfo,
)

logger = logging.getLogger(__name__)


class MqttAuditor:
    """Audit MQTT message brokers for authentication bypass and data leaks."""

    DEFAULT_PORT = 1883
    TLS_PORT = 8883

    def __init__(self, timeout: float = 3.5) -> None:
        self.timeout = timeout

    @staticmethod
    def encode_string(text: str) -> bytes:
        """Encode UTF-8 string prefixed by 2-byte length."""
        encoded = text.encode("utf-8")
        return len(encoded).to_bytes(2, "big") + encoded

    @classmethod
    def build_connect_packet(cls, client_id: str = "NetSpecter-Audit") -> bytes:
        """
        Build MQTT 3.1.1 CONNECT packet without credentials (clean session=1, keepalive=30s).
        """
        # Variable header
        var_header = (
            cls.encode_string("MQTT")
            + bytes([0x04])  # Protocol Level (4 = 3.1.1)
            + bytes([0x02])  # Connect Flags (Clean Session = 1, no auth)
            + (30).to_bytes(2, "big")  # Keepalive (30 sec)
        )
        # Payload: client ID only
        payload = cls.encode_string(client_id)
        rem_len = len(var_header) + len(payload)

        # Fixed Header: 0x10 (CONNECT) + Remaining Length
        return bytes([0x10, rem_len]) + var_header + payload

    @classmethod
    def build_subscribe_packet(cls, packet_id: int = 1, topics: list[str] | None = None) -> bytes:
        """
        Build MQTT SUBSCRIBE packet to listen for topics (QoS 0).
        """
        if topics is None:
            topics = ["#", "$SYS/#"]

        var_header = packet_id.to_bytes(2, "big")
        payload = bytearray()
        for t in topics:
            payload.extend(cls.encode_string(t))
            payload.append(0x00)  # QoS 0

        rem_len = len(var_header) + len(payload)
        return bytes([0x82, rem_len]) + var_header + bytes(payload)

    @classmethod
    def parse_publish_packet(cls, data: bytes) -> tuple[str | None, str | None]:
        """Parse incoming MQTT PUBLISH packet (0x30..0x3F) to extract topic and payload."""
        if not data or (data[0] & 0xF0) != 0x30:
            return None, None
        try:
            # Simple remaining length decode (assuming 1-byte for brevity or scan)
            offset = 2
            if len(data) < offset + 2:
                return None, None
            topic_len = int.from_bytes(data[offset : offset + 2], "big")
            offset += 2
            if len(data) < offset + topic_len:
                return None, None
            topic = data[offset : offset + topic_len].decode("utf-8", errors="ignore")
            offset += topic_len

            payload_bytes = data[offset:]
            payload_str = payload_bytes[:100].decode("utf-8", errors="replace").strip()
            return topic, payload_str
        except Exception:
            return None, None

    async def probe(
        self, host: str, port: int = DEFAULT_PORT, use_tls: bool = False
    ) -> tuple[MqttBrokerInfo | None, list[IotFinding]]:
        """Connect to MQTT broker, test anonymous authentication, and probe topics."""
        broker_info: MqttBrokerInfo | None = None
        findings: list[IotFinding] = []

        ssl_ctx = ssl.create_default_context() if use_tls else None
        if ssl_ctx:
            ssl_ctx.check_hostname = False
            ssl_ctx.verify_mode = ssl.CERT_NONE

        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port, ssl=ssl_ctx), timeout=self.timeout
            )
        except Exception as exc:
            logger.debug("MQTT connection to %s:%d failed: %s", host, port, exc)
            return None, findings

        try:
            broker_info = MqttBrokerInfo(port=port, is_tls=use_tls)

            # 1. Send CONNECT packet with no username/password
            writer.write(self.build_connect_packet())
            await writer.drain()

            connack = await asyncio.wait_for(reader.read(64), timeout=self.timeout)
            if not connack or len(connack) < 4 or connack[0] != 0x20:
                return broker_info, findings

            return_code = connack[3]
            if return_code == 0:
                broker_info.connected_cleanly = True
                broker_info.anonymous_access_allowed = True

                # 2. Try subscribing to wildcard '#' to intercept telemetry
                writer.write(self.build_subscribe_packet(packet_id=1, topics=["#", "$SYS/#"]))
                await writer.drain()

                # Read SUBACK (0x90) and subsequent incoming PUBLISH packets
                end_time = asyncio.get_event_loop().time() + 1.5
                while asyncio.get_event_loop().time() < end_time:
                    try:
                        msg = await asyncio.wait_for(reader.read(2048), timeout=0.8)
                        if not msg:
                            break
                        topic, sample = self.parse_publish_packet(msg)
                        if topic:
                            if topic not in broker_info.intercepted_topics:
                                broker_info.intercepted_topics.append(topic)
                            if sample:
                                broker_info.sample_payloads[topic] = sample
                            if topic.startswith("$SYS/"):
                                broker_info.sys_topic_accessible = True
                    except TimeoutError:
                        break
                    except Exception:
                        break

                # Generate Security Findings
                intercept_count = len(broker_info.intercepted_topics)
                sample_preview = (
                    ", ".join(broker_info.intercepted_topics[:4]) or "none observed yet"
                )

                findings.append(
                    IotFinding(
                        target=host,
                        port=port,
                        protocol=IotProtocol.MQTT,
                        device_type=IotDeviceType.IOT_BROKER,
                        severity=RiskSeverity.CRITICAL
                        if intercept_count > 0
                        else RiskSeverity.HIGH,
                        title=f"Anonymous MQTT IoT Broker Permitting Open Read/Write Access ({'TLS' if use_tls else 'Cleartext'})",
                        description=(
                            f"The MQTT broker on {host}:{port} permits unauthenticated anonymous client connections (CONNACK 0x00). "
                            f"Attackers can subscribe to the wildcard '#' topic to intercept live sensor streams, "
                            f"device commands, customer telemetry, or publish rogue control payloads to actuators. "
                            f"Observed {intercept_count} active topic(s): [{sample_preview}]."
                        ),
                        impact=(
                            "Unauthorized data exfiltration, injection of spoofed telemetry data into industrial dashboards, "
                            "and arbitrary remote execution of commands on subscriber edge IoT devices."
                        ),
                        remediation=(
                            "Enable mandatory client authentication with unique usernames and strong passwords or X.509 client certificates. "
                            "Configure granular Access Control Lists (ACLs) preventing wildcard '#' subscriptions. "
                            "Disable anonymous access (`allow_anonymous false` in Mosquitto/EMQX). "
                            "Enforce TLS encryption on port 8883."
                        ),
                        evidence={
                            "port": port,
                            "is_tls": use_tls,
                            "anonymous_allowed": True,
                            "topics_intercepted": broker_info.intercepted_topics[:10],
                            "sample_payloads": dict(list(broker_info.sample_payloads.items())[:5]),
                        },
                    )
                )

                if not use_tls:
                    findings.append(
                        IotFinding(
                            target=host,
                            port=port,
                            protocol=IotProtocol.MQTT,
                            device_type=IotDeviceType.IOT_BROKER,
                            severity=RiskSeverity.MEDIUM,
                            title="Unencrypted Cleartext MQTT Broker (TCP 1883)",
                            description=(
                                f"The MQTT broker on {host}:{port} transmits telemetry and control packets in plaintext without TLS encapsulation. "
                                "Adversaries on the local network path or upstream ISP can perform Man-in-the-Middle (MITM) snooping and tampering."
                            ),
                            impact="Passive eavesdropping on IoT sensor telemetry and device commands.",
                            remediation="Migrate traffic to TLS-encrypted MQTT (Port 8883) with TLS 1.3.",
                            evidence={"port": port, "is_tls": False},
                        )
                    )

            elif return_code in (4, 5):
                # Authentication is enforced (Good security posture)
                broker_info.anonymous_access_allowed = False
                logger.debug(
                    "MQTT broker on %s:%d enforces authentication (return_code=%d).",
                    host,
                    port,
                    return_code,
                )

        except Exception as exc:
            logger.debug("Error probing MQTT broker on %s:%d: %s", host, port, exc)
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

        return broker_info, findings
