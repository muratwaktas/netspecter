"""
NetSpecter SSH Protocol Probe.
Actively interacts with SSH services to extract RFC 4253 protocol identifiers,
software products (OpenSSH, Dropbear, Cisco-SSH), version strings, and OS distributions.
"""

from __future__ import annotations

import asyncio
import re

from netspecter.scanner.probes.base import BaseProbe
from netspecter.scanner.probes.cpe import generate_cpe_23
from netspecter.scanner.probes.models import ProbeResult

# Regex matching RFC 4253 SSH identification: SSH-protoversion-softwareversion [comments]
SSH_IDENT_REGEX = re.compile(r"^SSH-([0-9.]+)-([^\s\r\n]+)(?:[ \t]+([^\r\n]+))?", re.IGNORECASE)
SOFTWARE_SPLIT_REGEX = re.compile(r"^([A-Za-z_-]+)[_-]([\d.]+p?\d*)", re.IGNORECASE)


class SshProbe(BaseProbe):
    """Deep protocol probe for SSH daemons."""

    name = "SSH Protocol Probe"
    protocol_name = "ssh"
    default_ports = [22, 2222]
    priority = 20

    def can_probe(self, port: int, banner: str | None = None) -> bool:
        if port in self.default_ports:
            return True
        if banner and "SSH-" in banner:
            return True
        return False

    async def probe(
        self,
        ip: str,
        port: int,
        timeout: float = 2.0,
        banner: str | None = None,
    ) -> ProbeResult | None:
        raw_line = banner.strip() if banner and banner.startswith("SSH-") else None

        if not raw_line:
            conn = await self._safe_connect(ip, port, timeout=timeout)
            if not conn:
                return None
            reader, writer = conn

            try:
                # Read server greeting banner
                line_bytes = await asyncio.wait_for(reader.readline(), timeout=timeout)
                raw_line = line_bytes.decode("utf-8", errors="replace").strip()
                # Send polite client identification and close
                writer.write(b"SSH-2.0-NetSpecter_1.0\r\n")
                await writer.drain()
            except Exception:
                pass
            finally:
                writer.close()
                await writer.wait_closed()

        if not raw_line or not raw_line.startswith("SSH-"):
            return None

        match = SSH_IDENT_REGEX.match(raw_line)
        if not match:
            return ProbeResult(
                matched=True,
                service_name="SSH",
                banner=raw_line[:120],
            )

        proto_version = match.group(1)
        software_token = match.group(2)
        comment = match.group(3) or ""

        product = software_token
        version = None
        os_family = None

        # Parse software token: e.g. OpenSSH_9.6p1 -> OpenSSH, 9.6p1
        soft_match = SOFTWARE_SPLIT_REGEX.match(software_token)
        if soft_match:
            product = soft_match.group(1)
            version = soft_match.group(2)

        # Detect operating system from comment or banner:
        # e.g. Ubuntu-3ubuntu13.5, Debian-5+deb12u1, FreeBSD, Raspi
        combined_text = f"{software_token} {comment}".lower()
        if "ubuntu" in combined_text:
            os_family = "Linux (Ubuntu)"
        elif "debian" in combined_text:
            os_family = "Linux (Debian)"
        elif (
            "centos" in combined_text
            or "rhel" in combined_text
            or "el7" in combined_text
            or "el8" in combined_text
        ):
            os_family = "Linux (RHEL/CentOS)"
        elif "freebsd" in combined_text:
            os_family = "FreeBSD"
        elif "raspbian" in combined_text or "raspi" in combined_text:
            os_family = "Linux (Raspberry Pi)"
        elif "cisco" in combined_text:
            os_family = "Cisco IOS"

        cpe = generate_cpe_23(product, version)

        return ProbeResult(
            matched=True,
            service_name="SSH",
            product=product,
            version=version,
            extra_info=f"protocol {proto_version}" + (f" ({comment})" if comment else ""),
            banner=raw_line[:150],
            cpe=cpe,
            os_family=os_family,
            metadata={
                "ssh_protocol": proto_version,
                "raw_ident": raw_line,
                "software_token": software_token,
                "comment": comment,
            },
        )
