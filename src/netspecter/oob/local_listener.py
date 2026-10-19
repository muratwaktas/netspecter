"""
NetSpecter Local Out-of-Band (OOB) Callback Listener.
Provides an integrated, standalone DNS and HTTP/HTTPS callback server for
internal network engagements, air-gapped environments, and zero-external-dependency testing.
"""

from __future__ import annotations

import asyncio
import logging
import struct
from uuid import uuid4

from netspecter.oob.models import OobInteraction, OobInteractionType, OobSession

logger = logging.getLogger("netspecter.oob.local")


class DnsPacketHandler:
    """Parses and generates RFC 1035 DNS datagrams."""

    @staticmethod
    def parse_query(data: bytes) -> tuple[int, str, int]:
        """
        Extracts Transaction ID, QNAME, and QTYPE from raw DNS request bytes.
        Returns: (tx_id, qname, qtype)
        """
        if len(data) < 12:
            return 0, "", 0

        tx_id = struct.unpack(">H", data[:2])[0]
        # Query Name starts at offset 12
        idx = 12
        labels = []

        while idx < len(data):
            length = data[idx]
            if length == 0:
                idx += 1
                break
            # DNS compression pointers (0xC0) or label length
            if length >= 0xC0:
                idx += 2
                break
            idx += 1
            label = data[idx : idx + length].decode("ascii", errors="ignore")
            labels.append(label)
            idx += length

        qname = ".".join(labels)
        qtype = 1  # Default A
        if idx + 2 <= len(data):
            qtype = struct.unpack(">H", data[idx : idx + 2])[0]

        return tx_id, qname, qtype

    @staticmethod
    def build_response(tx_id: int, qname: str, qtype: int, resolve_ip: str = "127.0.0.1") -> bytes:
        """Constructs a basic standard DNS A response."""
        # Flags: Standard query response, No error (0x8180)
        flags = 0x8180
        qdcount = 1
        ancount = 1 if qtype == 1 else 0
        nscount = 0
        arcount = 0

        header = struct.pack(">HHHHHH", tx_id, flags, qdcount, ancount, nscount, arcount)

        # Question section
        q_bytes = bytearray()
        for part in qname.split("."):
            q_bytes.append(len(part))
            q_bytes.extend(part.encode("ascii"))
        q_bytes.append(0)
        q_bytes.extend(struct.pack(">HH", qtype, 1))  # QTYPE, QCLASS IN (1)

        # Answer section (if type A)
        ans_bytes = bytearray()
        if qtype == 1:
            ans_bytes.extend(b"\xc0\x0c")  # Pointer to qname at offset 12
            ans_bytes.extend(
                struct.pack(">HHIH", 1, 1, 60, 4)
            )  # TYPE A, CLASS IN, TTL 60, RDLENGTH 4
            ip_parts = [int(p) for p in resolve_ip.split(".")]
            ans_bytes.extend(bytes(ip_parts))

        return header + bytes(q_bytes) + bytes(ans_bytes)


class LocalOobListener:
    """
    Embedded local listener handling simultaneous HTTP and DNS callbacks.
    Zero external dependencies, ideal for internal pentesting and automated tests.
    """

    def __init__(
        self,
        listen_host: str = "127.0.0.1",
        http_port: int = 8888,
        dns_port: int = 5353,
    ) -> None:
        self.listen_host = listen_host
        self.http_port = http_port
        self.dns_port = dns_port
        self.is_running = False

        self._http_server: asyncio.Server | None = None
        self._dns_transport: asyncio.DatagramTransport | None = None
        self._interactions: list[OobInteraction] = []
        self._interaction_events: asyncio.Queue[OobInteraction] = asyncio.Queue()
        self._session: OobSession | None = None

    @property
    def interactions(self) -> list[OobInteraction]:
        return list(self._interactions)

    @property
    def session(self) -> OobSession | None:
        return self._session

    async def start(self) -> OobSession:
        """Starts HTTP and DNS servers asynchronously."""
        correlation_id = uuid4().hex[:16]
        domain = f"{self.listen_host}.nip.io"

        # 1. Start HTTP server
        self._http_server = await asyncio.start_server(
            self._handle_http_connection,
            self.listen_host,
            self.http_port,
        )

        # 2. Start UDP DNS listener
        loop = asyncio.get_running_loop()

        class DnsServerProtocol(asyncio.DatagramProtocol):
            def __init__(self, outer: LocalOobListener) -> None:
                self.outer = outer
                self.transport: asyncio.DatagramTransport | None = None

            def connection_made(self, transport: asyncio.DatagramTransport) -> None:  # type: ignore[override]
                self.transport = transport
                self.outer._dns_transport = transport

            def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
                self.outer._handle_dns_packet(data, addr, self.transport)

        try:
            transport, _ = await loop.create_datagram_endpoint(
                lambda: DnsServerProtocol(self),
                local_addr=(self.listen_host, self.dns_port),
            )
            self._dns_transport = transport
        except Exception as e:
            logger.warning("local_dns_listener_bind_failed port=%d error=%s", self.dns_port, e)

        self.is_running = True
        self._session = OobSession(
            server_url=f"http://{self.listen_host}:{self.http_port}",
            domain=domain,
            correlation_id=correlation_id,
            is_local=True,
        )

        logger.info(
            "local_oob_listener_started http_port=%d dns_port=%d host=%s",
            self.http_port,
            self.dns_port,
            self.listen_host,
        )
        return self._session

    def _handle_dns_packet(
        self,
        data: bytes,
        addr: tuple[str, int],
        transport: asyncio.DatagramTransport | None,
    ) -> None:
        """Parses DNS query and records OobInteraction."""
        tx_id, qname, qtype = DnsPacketHandler.parse_query(data)
        if not qname:
            return

        # Extract token from the query name (first subdomain label)
        token = qname.split(".")[0]

        qtype_names = {1: "A", 28: "AAAA", 16: "TXT", 5: "CNAME", 15: "MX"}
        qtype_str = qtype_names.get(qtype, f"TYPE_{qtype}")

        interaction = OobInteraction(
            token=token,
            interaction_type=OobInteractionType.DNS,
            protocol="DNS",
            client_ip=addr[0],
            client_port=addr[1],
            query=qname,
            q_type=qtype_str,
            raw_data={"tx_id": tx_id, "data_len": len(data)},
        )

        self._interactions.append(interaction)
        self._interaction_events.put_nowait(interaction)
        if self._session:
            self._session.interactions_received.append(interaction)

        logger.info(
            "local_oob_dns_interaction client=%s qname=%s qtype=%s", addr[0], qname, qtype_str
        )

        # Send response back if transport available
        if transport:
            try:
                resp = DnsPacketHandler.build_response(
                    tx_id, qname, qtype, resolve_ip=self.listen_host
                )
                transport.sendto(resp, addr)
            except Exception:
                pass

    async def _handle_http_connection(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        """Parses incoming HTTP request and records OobInteraction."""
        try:
            peer = writer.get_extra_info("peername")
            client_ip = peer[0] if peer else "127.0.0.1"
            client_port = peer[1] if peer else None

            # Read request line and headers
            line = await reader.readline()
            if not line:
                writer.close()
                await writer.wait_closed()
                return

            req_line = line.decode("utf-8", errors="ignore").strip()
            parts = req_line.split()
            method = parts[0] if parts else "GET"
            path = parts[1] if len(parts) > 1 else "/"

            headers: dict[str, str] = {}
            while True:
                header_line = await reader.readline()
                if not header_line or header_line in (b"\r\n", b"\n"):
                    break
                h_str = header_line.decode("utf-8", errors="ignore").strip()
                if ":" in h_str:
                    k, v = h_str.split(":", 1)
                    headers[k.strip().lower()] = v.strip()

            # Token resolution: check path /token, query ?token=..., or Host header
            token = "unknown"
            clean_path = path.split("?")[0].strip("/")
            if clean_path:
                token = clean_path.split("/")[0]

            host_header = headers.get("host", "")
            if "." in host_header:
                sub = host_header.split(".")[0]
                if len(sub) >= 4:
                    token = sub

            interaction = OobInteraction(
                token=token,
                interaction_type=OobInteractionType.HTTP,
                protocol="HTTP",
                client_ip=client_ip,
                client_port=client_port,
                query=path,
                http_method=method,
                http_headers=headers,
                http_raw_request=req_line,
                raw_data={"path": path, "headers": headers},
            )

            self._interactions.append(interaction)
            self._interaction_events.put_nowait(interaction)
            if self._session:
                self._session.interactions_received.append(interaction)

            logger.info(
                "local_oob_http_interaction client=%s method=%s path=%s token=%s",
                client_ip,
                method,
                path,
                token,
            )

            # Reply with HTTP 200 OK
            body = b"OK\n"
            resp = (
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: text/plain\r\n"
                b"Content-Length: " + str(len(body)).encode("ascii") + b"\r\n"
                b"Connection: close\r\n"
                b"\r\n" + body
            )
            writer.write(resp)
            await writer.drain()

        except Exception as e:
            logger.debug("local_oob_http_error error=%s", e)
        finally:
            writer.close()
            await writer.wait_closed()

    async def get_next_interaction(self, timeout: float = 5.0) -> OobInteraction | None:
        """Awaits next captured interaction event."""
        try:
            return await asyncio.wait_for(self._interaction_events.get(), timeout=timeout)
        except TimeoutError:
            return None

    async def stop(self) -> None:
        """Gracefully stops HTTP and DNS listeners."""
        self.is_running = False
        if self._http_server:
            try:
                self._http_server.close()
                await self._http_server.wait_closed()
            except Exception:
                pass
            self._http_server = None

        if self._dns_transport:
            try:
                self._dns_transport.close()
            except Exception:
                pass
            self._dns_transport = None

        logger.info("local_oob_listener_stopped")
