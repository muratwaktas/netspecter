"""
NetSpecter Asynchronous MITM HTTP & HTTPS Proxy Server.
Implements RFC 7231 CONNECT tunneling, transparent TLS termination via dynamic CA,
upstream request forwarding, tamper evaluation, and bidirectional streaming.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Callable
from typing import Any
from urllib.parse import urlparse

import httpx

from netspecter.proxy.ca import CertificateAuthority
from netspecter.proxy.models import (
    ProxyFlow,
    ProxyRequest,
    ProxyResponse,
    ProxySessionStats,
)
from netspecter.proxy.tamper import TamperEngine

logger = logging.getLogger("netspecter.proxy.server")


class MitmProxyServer:
    """
    High-performance asynchronous MITM proxy server capable of decrypting HTTPS
    traffic on the fly, applying tampering rules, and logging audit flows.
    """

    def __init__(
        self,
        ca: CertificateAuthority,
        tamper_engine: TamperEngine | None = None,
        listen_host: str = "127.0.0.1",
        listen_port: int = 8080,
        upstream_timeout: float = 30.0,
    ) -> None:
        self.ca = ca
        self.tamper = tamper_engine or TamperEngine()
        self.listen_host = listen_host
        self.listen_port = listen_port
        self.upstream_timeout = upstream_timeout

        self._server: asyncio.Server | None = None
        self._is_running = False
        self.stats = ProxySessionStats()
        self._start_time: float = 0.0

        # Flow listeners (e.g. Dashboard WebSocket, UI table, or Logger)
        self.flow_listeners: list[Callable[[ProxyFlow], Any]] = []

        # Upstream HTTP client
        self._http_client: httpx.AsyncClient | None = None

    @property
    def is_running(self) -> bool:
        return self._is_running

    def add_flow_listener(self, listener: Callable[[ProxyFlow], Any]) -> None:
        """Subscribes an observer callback to completed proxy flows."""
        self.flow_listeners.append(listener)

    async def start(self) -> None:
        """Binds and starts the TCP proxy listener."""
        self._start_time = time.time()
        self._http_client = httpx.AsyncClient(
            verify=False,
            timeout=httpx.Timeout(self.upstream_timeout),
            follow_redirects=False,
        )

        self._server = await asyncio.start_server(
            self._handle_client_connection,
            self.listen_host,
            self.listen_port,
        )
        self._is_running = True
        logger.info(
            "mitm_proxy_started host=%s port=%d ca=%s",
            self.listen_host,
            self.listen_port,
            self.ca.ca_name,
        )

    async def stop(self) -> None:
        """Gracefully shuts down proxy server and closes active connections."""
        self._is_running = False
        if self._server:
            self._server.close()
            await self._server.wait_closed()
        if self._http_client:
            await self._http_client.aclose()
        logger.info("mitm_proxy_stopped")

    async def _handle_client_connection(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        """Entrypoint for incoming TCP client connections."""
        self.stats.active_connections += 1
        peername = writer.get_extra_info("peername")
        client_ip = peername[0] if peername else "127.0.0.1"

        try:
            # 1. Read first HTTP request line
            line = await reader.readline()
            if not line:
                return

            req_line = line.decode("latin-1", errors="replace").strip()
            parts = req_line.split(" ")
            if len(parts) < 2:
                return

            method = parts[0].upper()
            target = parts[1]

            if method == "CONNECT":
                await self._handle_https_connect(reader, writer, client_ip, target)
            else:
                await self._handle_plain_http(reader, writer, client_ip, method, target, line)

        except Exception as e:
            logger.debug("proxy_connection_error client=%s error=%s", client_ip, e)
        finally:
            self.stats.active_connections = max(0, self.stats.active_connections - 1)
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    async def _handle_https_connect(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        client_ip: str,
        target: str,
    ) -> None:
        """
        Handles HTTPS CONNECT tunnels:
        1. Reads and drains CONNECT headers.
        2. Responds with HTTP/1.1 200 Connection Established.
        3. Dynamically wraps client connection in TLS with auto-generated leaf cert.
        4. Decrypts and processes standard HTTP requests inside the TLS tunnel.
        """
        # Drain CONNECT headers
        while True:
            header_line = await reader.readline()
            if not header_line or header_line in (b"\r\n", b"\n"):
                break

        # Extract target host and port
        if ":" in target:
            target_host, port_str = target.split(":", 1)
            target_port = int(port_str)
        else:
            target_host = target
            target_port = 443

        # Respond 200 Connection Established
        writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        await writer.drain()

        # Wrap client stream with TLS
        ssl_ctx = self.ca.get_ssl_context(target_host)
        loop = asyncio.get_running_loop()

        transport = writer.transport
        protocol = asyncio.StreamReaderProtocol(reader)

        tls_transport = await loop.start_tls(
            transport,
            protocol,
            ssl_ctx,
            server_side=True,
            server_hostname=target_host,
        )

        if not isinstance(tls_transport, asyncio.WriteTransport):
            logger.error("start_tls_failed_no_write_transport host=%s", target_host)
            return

        tls_writer = asyncio.StreamWriter(tls_transport, protocol, reader, loop)

        # Process decrypted HTTP requests in loop (Keep-Alive)
        while not reader.at_eof():
            req_line_bytes = await reader.readline()
            if not req_line_bytes:
                break

            req_line = req_line_bytes.decode("latin-1", errors="replace").strip()
            if not req_line:
                continue

            parts = req_line.split(" ")
            if len(parts) < 2:
                break

            inner_method = parts[0].upper()
            inner_path = parts[1]

            # Read headers
            headers, raw_header_bytes = await self._read_headers(reader)

            # Read body based on Content-Length
            body = await self._read_body(reader, headers)

            # Construct full URL
            scheme = "https"
            port_suffix = f":{target_port}" if target_port != 443 else ""
            full_url = f"{scheme}://{target_host}{port_suffix}{inner_path}"

            proxy_req = ProxyRequest(
                client_ip=client_ip,
                method=inner_method,
                url=full_url,
                scheme=scheme,
                host=target_host,
                port=target_port,
                path=inner_path,
                headers=headers,
                body=body,
                is_tls=True,
            )

            # Process request through tamper / intercept / forward pipeline
            should_close = await self._forward_and_respond(tls_writer, proxy_req)
            if should_close:
                break

    async def _handle_plain_http(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        client_ip: str,
        method: str,
        target: str,
        first_line_bytes: bytes,
    ) -> None:
        """Handles explicit HTTP proxying (GET http://example.com/index.html)."""
        headers, _ = await self._read_headers(reader)
        body = await self._read_body(reader, headers)

        if target.startswith("http://") or target.startswith("https://"):
            parsed = urlparse(target)
            scheme = parsed.scheme
            host = parsed.hostname or headers.get("Host", "localhost")
            port = parsed.port or (443 if scheme == "https" else 80)
            path = parsed.path or "/"
            if parsed.query:
                path = f"{path}?{parsed.query}"
            full_url = target
        else:
            host_header = headers.get("Host", "localhost")
            host = host_header.split(":")[0]
            port = int(host_header.split(":")[1]) if ":" in host_header else 80
            scheme = "http"
            path = target
            full_url = f"http://{host_header}{path}"

        proxy_req = ProxyRequest(
            client_ip=client_ip,
            method=method,
            url=full_url,
            scheme=scheme,
            host=host,
            port=port,
            path=path,
            headers=headers,
            body=body,
            is_tls=False,
        )

        await self._forward_and_respond(writer, proxy_req)

    async def _forward_and_respond(
        self,
        writer: asyncio.StreamWriter,
        req: ProxyRequest,
    ) -> bool:
        """
        Applies request tamper rules, executes upstream call, applies response tamper rules,
        sends wire bytes to client, and notifies flow listeners.
        """
        self.stats.requests_total += 1
        self.stats.bytes_received += len(req.body)

        # 1. Apply Request Tamper Rules
        req, should_drop = self.tamper.apply_request_rules(req)
        if should_drop:
            writer.write(
                b"HTTP/1.1 403 Forbidden (Blocked by NetSpecter Rule)\r\nContent-Length: 0\r\n\r\n"
            )
            await writer.drain()
            return True

        # 2. Handle Manual Interception
        if self.tamper.intercept_enabled:
            intercepted_req, was_paused = await self.tamper.handle_manual_intercept(req)
            if intercepted_req is None:
                # User chose DROP
                writer.write(
                    b"HTTP/1.1 502 Bad Gateway (Dropped by Interceptor)\r\nContent-Length: 0\r\n\r\n"
                )
                await writer.drain()
                return True
            req = intercepted_req

        # 3. Forward to Upstream Target
        if not self._http_client:
            return True

        flow = ProxyFlow(request=req)
        start_ts = time.time()
        try:
            # Filter hop-by-hop headers before forwarding
            fwd_headers = {
                k: v
                for k, v in req.headers.items()
                if k.lower() not in ("proxy-connection", "connection", "keep-alive")
            }

            resp = await self._http_client.request(
                method=req.method,
                url=req.url,
                headers=fwd_headers,
                content=req.body if req.body else None,
            )

            duration_ms = (time.time() - start_ts) * 1000.0

            # Construct ProxyResponse
            resp_headers = dict(resp.headers)
            proxy_resp = ProxyResponse(
                request_id=req.id,
                status_code=resp.status_code,
                reason=resp.reason_phrase or "OK",
                headers=resp_headers,
                body=resp.content,
                duration_ms=duration_ms,
                is_tls=req.is_tls,
            )

            # 4. Apply Response Tamper Rules
            proxy_resp, resp_dropped = self.tamper.apply_response_rules(proxy_resp)
            if resp_dropped:
                writer.write(
                    b"HTTP/1.1 502 Bad Gateway (Response Dropped by NetSpecter Rule)\r\n\r\n"
                )
                await writer.drain()
                return True

            flow.response = proxy_resp
            flow.is_tampered = req.is_modified or proxy_resp.is_modified

            # 5. Write response back to client
            # Ensure Content-Length matches final body length
            proxy_resp.headers["Content-Length"] = str(len(proxy_resp.body))
            # Strip chunked encoding if body was uncompressed/buffered
            proxy_resp.headers.pop("Transfer-Encoding", None)

            writer.write(proxy_resp.raw_http_bytes())
            await writer.drain()

            self.stats.responses_total += 1
            self.stats.bytes_sent += len(proxy_resp.body)
            if flow.is_tampered:
                self.stats.tampered_flows += 1

        except Exception as e:
            logger.error("proxy_upstream_failed url=%s error=%s", req.url, e)
            err_body = f"NetSpecter Upstream Connect Error: {e}".encode()
            err_resp = (
                f"HTTP/1.1 502 Bad Gateway\r\n"
                f"Content-Type: text/plain\r\n"
                f"Content-Length: {len(err_body)}\r\n\r\n"
            ).encode() + err_body
            writer.write(err_resp)
            await writer.drain()

        # 6. Notify observers
        for listener in self.flow_listeners:
            try:
                res = listener(flow)
                if asyncio.iscoroutine(res):
                    asyncio.create_task(res)
            except Exception as e:
                logger.debug("listener_notification_error error=%s", e)

        return False

    async def _read_headers(
        self,
        reader: asyncio.StreamReader,
    ) -> tuple[dict[str, str], bytes]:
        """Reads HTTP headers until double CRLF."""
        headers: dict[str, str] = {}
        raw_accum = bytearray()

        while True:
            line_bytes = await reader.readline()
            if not line_bytes or line_bytes in (b"\r\n", b"\n"):
                break
            raw_accum.extend(line_bytes)
            line_str = line_bytes.decode("latin-1", errors="replace").strip()
            if ":" in line_str:
                k, v = line_str.split(":", 1)
                headers[k.strip()] = v.strip()

        return headers, bytes(raw_accum)

    async def _read_body(
        self,
        reader: asyncio.StreamReader,
        headers: dict[str, str],
    ) -> bytes:
        """Reads body content based on Content-Length header."""
        for k, v in headers.items():
            if k.lower() == "content-length":
                try:
                    length = int(v.strip())
                    if length > 0:
                        return await reader.readexactly(length)
                except (ValueError, asyncio.IncompleteReadError):
                    return b""
        return b""
