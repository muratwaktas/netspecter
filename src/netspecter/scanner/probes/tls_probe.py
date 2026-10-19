"""
NetSpecter TLS/SSL Deep Protocol Probe.
Executes native TLS handshakes with ALPN negotiation to extract negotiated protocol versions,
cipher suites, X.509 peer certificate hierarchies, SANs, and encapsulated HTTPS banners.
"""

from __future__ import annotations

import asyncio
import re
import ssl
from typing import Any

from netspecter.scanner.probes.base import BaseProbe
from netspecter.scanner.probes.cpe import generate_cpe_23
from netspecter.scanner.probes.models import ProbeResult

TITLE_REGEX = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
SERVER_REGEX = re.compile(r"^Server:\s*(.+)$", re.IGNORECASE | re.MULTILINE)


class TlsProbe(BaseProbe):
    """Deep probe for TLS/SSL handshakes, X.509 certificates, and HTTPS encapsulation."""

    name = "TLS/SSL Protocol Probe"
    protocol_name = "tls"
    default_ports = [443, 8443, 9443, 465, 993, 995, 2083, 2376]
    priority = 15

    def can_probe(self, port: int, banner: str | None = None) -> bool:
        if port in self.default_ports:
            return True
        if banner and any(kw in banner for kw in ("HTTPS", "SSL", "TLS")):
            return True
        return False

    async def probe(
        self,
        ip: str,
        port: int,
        timeout: float = 2.5,
        banner: str | None = None,
    ) -> ProbeResult | None:
        ssl_ctx = ssl.create_default_context()
        ssl_ctx.check_hostname = False
        ssl_ctx.verify_mode = ssl.CERT_NONE
        try:
            ssl_ctx.set_alpn_protocols(["h2", "http/1.1"])
        except Exception:
            pass

        conn = await self._safe_connect(ip, port, timeout=timeout, ssl_ctx=ssl_ctx)
        if not conn:
            return None
        reader, writer = conn

        cipher_info = None
        tls_version = None
        alpn_proto = None
        cert_dict: dict[str, Any] = {}
        subject_cn = None
        issuer_cn = None
        sans_list: list[str] = []
        is_self_signed = False

        try:
            # Extract underlying SSL object
            ssl_obj = writer.get_extra_info("ssl_object")
            if ssl_obj:
                cipher_info = ssl_obj.cipher()
                tls_version = ssl_obj.version()
                alpn_proto = ssl_obj.selected_alpn_protocol()
                try:
                    cert_dict = ssl_obj.getpeercert() or {}
                except Exception:
                    cert_dict = {}

                # Parse certificate subject & issuer
                if cert_dict:
                    subject = dict(x[0] for x in cert_dict.get("subject", ()))
                    issuer = dict(x[0] for x in cert_dict.get("issuer", ()))
                    subject_cn = subject.get("commonName")
                    issuer_cn = issuer.get("commonName")
                    if subject_cn and issuer_cn and subject_cn == issuer_cn:
                        is_self_signed = True

                    san_entries = cert_dict.get("subjectAltName", ())
                    sans_list = [
                        entry[1] for entry in san_entries if len(entry) >= 2 and entry[0] == "DNS"
                    ]

            # Try to grab encapsulated HTTPS banner
            req = (
                f"GET / HTTP/1.1\r\n"
                f"Host: {subject_cn or ip}:{port}\r\n"
                f"User-Agent: NetSpecter/1.0 (+https://github.com/netspecter)\r\n"
                f"Connection: close\r\n\r\n"
            )
            writer.write(req.encode("utf-8"))
            await writer.drain()

            raw_resp = await asyncio.wait_for(reader.read(3072), timeout=timeout)
            http_text = raw_resp.decode("utf-8", errors="replace")
        except Exception:
            http_text = ""
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

        product = None
        version = None
        html_title = None

        if http_text:
            server_match = SERVER_REGEX.search(http_text)
            if server_match:
                server_val = server_match.group(1).strip()
                if "/" in server_val:
                    product, version = server_val.split("/", 1)
                    version = version.split()[0]
                else:
                    product = server_val

            title_match = TITLE_REGEX.search(http_text)
            if title_match:
                html_title = title_match.group(1).strip()

        cpe = generate_cpe_23(product, version)

        extra_parts = [tls_version or "TLS"]
        if cipher_info and isinstance(cipher_info, tuple) and len(cipher_info) > 0:
            extra_parts.append(cipher_info[0])
        if alpn_proto:
            extra_parts.append(f"ALPN:{alpn_proto}")
        if is_self_signed:
            extra_parts.append("Self-Signed")

        metadata: dict[str, Any] = {
            "tls_version": tls_version,
            "cipher": cipher_info[0] if cipher_info else None,
            "alpn": alpn_proto,
            "subject_cn": subject_cn,
            "issuer_cn": issuer_cn,
            "subject_alt_names": sans_list,
            "is_self_signed": is_self_signed,
            "html_title": html_title,
        }

        return ProbeResult(
            matched=True,
            service_name="HTTPS",
            product=product or "HTTPS Server",
            version=version,
            extra_info=" | ".join(extra_parts),
            banner=f"TLS Cert: {subject_cn or 'Unknown'} (Issued by: {issuer_cn or 'Unknown'})",
            cpe=cpe,
            ssl_enabled=True,
            tls_cert_subject=subject_cn,
            tls_cert_issuer=issuer_cn,
            metadata=metadata,
        )
