"""
NetSpecter MongoDB Protocol Probe.
Sends wire protocol handshake (OP_MSG / OP_QUERY hello) to identify MongoDB
database instances, extract exact version strings, and test for unauthenticated access.
"""

from __future__ import annotations

import asyncio
import re
import struct
from typing import Any

from netspecter.scanner.probes.base import BaseProbe
from netspecter.scanner.probes.cpe import generate_cpe_23
from netspecter.scanner.probes.models import ProbeResult


class MongoProbe(BaseProbe):
    """Deep protocol probe for MongoDB databases."""

    name = "MongoDB Protocol Probe"
    protocol_name = "mongodb"
    default_ports = [27017, 27018]
    priority = 20

    async def probe(
        self,
        ip: str,
        port: int,
        timeout: float = 2.0,
        banner: str | None = None,
    ) -> ProbeResult | None:
        conn = await self._safe_connect(ip, port, timeout=timeout)
        if not conn:
            return None

        reader, writer = conn
        try:
            # 1. Construct OP_MSG 'hello' payload (MongoDB 3.6+)
            # Document: {"hello": 1, "$db": "admin"}
            doc = (
                b"\x1f\x00\x00\x00"  # doc length (31 bytes)
                b"\x10hello\x00\x01\x00\x00\x00"  # hello: 1
                b"\x02$db\x00\x06\x00\x00\x00admin\x00"  # $db: "admin"
                b"\x00"  # null terminator
            )
            # Section 0: kind 0x00 + document
            body = b"\x00" + doc
            msg_len = 16 + 4 + len(body)
            # Header: length, requestID (1), responseTo (0), opCode (2013 = OP_MSG), flagBits (0)
            op_msg_packet = struct.pack("<iiiiI", msg_len, 1, 0, 2013, 0) + body

            writer.write(op_msg_packet)
            await asyncio.wait_for(writer.drain(), timeout=timeout)

            # Read response header (16 bytes)
            raw_header = await asyncio.wait_for(reader.read(16), timeout=timeout)
            if len(raw_header) < 16:
                # Fallback: Try OP_QUERY isMaster (legacy Mongo <= 3.4)
                return await self._try_legacy_op_query(ip, port, timeout)

            resp_len, _, _, op_code = struct.unpack("<iiii", raw_header[:16])
            if resp_len > 10_000_000 or resp_len < 16:
                writer.close()
                await writer.wait_closed()
                return None

            payload_len = resp_len - 16
            response_body = await asyncio.wait_for(reader.read(payload_len), timeout=timeout)

            writer.close()
            await writer.wait_closed()

            return self._parse_mongo_response(response_body, port)

        except Exception:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass
            return None

    async def _try_legacy_op_query(self, ip: str, port: int, timeout: float) -> ProbeResult | None:
        """Fallback to OP_QUERY 2004 for legacy MongoDB instances."""
        conn = await self._safe_connect(ip, port, timeout=timeout)
        if not conn:
            return None
        reader, writer = conn
        try:
            # OP_QUERY: {"isMaster": 1}
            doc = b"\x13\x00\x00\x00\x10isMaster\x00\x01\x00\x00\x00\x00"
            coll = b"admin.$cmd\x00"
            flags = b"\x00\x00\x00\x00"
            skip = b"\x00\x00\x00\x00"
            ret = b"\xff\xff\xff\xff"
            body = flags + coll + skip + ret + doc
            msg_len = 16 + len(body)
            op_query = struct.pack("<iiii", msg_len, 2, 0, 2004) + body

            writer.write(op_query)
            await asyncio.wait_for(writer.drain(), timeout=timeout)

            raw_header = await asyncio.wait_for(reader.read(16), timeout=timeout)
            if len(raw_header) < 16:
                writer.close()
                await writer.wait_closed()
                return None

            resp_len, _, _, _ = struct.unpack("<iiii", raw_header[:16])
            payload = await asyncio.wait_for(reader.read(resp_len - 16), timeout=timeout)
            writer.close()
            await writer.wait_closed()
            return self._parse_mongo_response(payload, port)
        except Exception:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass
            return None

    def _parse_mongo_response(self, payload: bytes, port: int) -> ProbeResult | None:
        """Parses MongoDB wire response payload and extracts metadata and version."""
        payload_str = payload.decode("latin1", errors="replace")

        # Check for signature indicators: "isWritablePrimary", "ismaster", "maxWireVersion", "gitVersion"
        is_mongo = (
            "isWritablePrimary" in payload_str
            or "ismaster" in payload_str.lower()
            or "maxwireversion" in payload_str.lower()
            or "mongodb" in payload_str.lower()
        )

        if not is_mongo:
            return None

        # Extract version if present in payload
        version: str | None = None
        m_ver = re.search(r"version\x00[\x02-\x10]?([0-9]+\.[0-9]+\.[0-9]+)", payload_str)
        if not m_ver:
            m_ver = re.search(r"\b([0-9]+\.[0-9]+\.[0-9]+)\b", payload_str)
        if m_ver:
            version = m_ver.group(1)

        # Wire version tells us the MongoDB major release branch
        max_wire = None
        m_wire = re.search(r"maxWireVersion\x00(.)", payload_str)
        if m_wire:
            max_wire = ord(m_wire.group(1))

        # Check if auth is not strictly required for metadata query
        auth_unrestricted = "ok" in payload_str

        metadata: dict[str, Any] = {
            "max_wire_version": max_wire,
            "read_only": "readOnly\x00\x01" in payload_str,
            "unauthenticated_probe_success": auth_unrestricted,
        }

        cpe = generate_cpe_23("mongodb", version)

        return ProbeResult(
            matched=True,
            service_name="mongodb",
            product="MongoDB",
            version=version,
            banner=f"MongoDB {version or 'Instance'}",
            extra_info=f"Wire Version: {max_wire}" if max_wire else None,
            cpe=cpe,
            metadata=metadata,
            confidence=0.95,
        )
