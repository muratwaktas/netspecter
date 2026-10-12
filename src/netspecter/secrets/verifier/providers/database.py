"""
NetSpecter Database Connection String Live Verifier.
Parses PostgreSQL, MySQL, Redis, and MongoDB connection strings,
probes service endpoints via non-destructive TCP socket checks,
and performs safe authentication verification against Redis instances.
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any
from urllib.parse import urlparse

import httpx

from netspecter.secrets.verifier.base import BaseSecretVerifier
from netspecter.secrets.verifier.models import VerificationResult, VerificationStatus

logger = logging.getLogger("netspecter.secrets.verifier.database")

DEFAULT_PORTS = {
    "postgres": 5432,
    "postgresql": 5432,
    "mysql": 3306,
    "redis": 6379,
    "mongodb": 27017,
    "amqp": 5672,
}


class DatabaseURISecretVerifier(BaseSecretVerifier):
    """Active verifier for database connection strings and URIs."""

    name = "Database Connection String Verifier"
    provider = "Database Engine"
    supported_rules = [
        "Database Connection String with Credentials",
    ]
    default_timeout = 2.5

    async def verify(
        self,
        raw_secret: str,
        context: dict[str, Any] | None = None,
        client: httpx.AsyncClient | None = None,
    ) -> VerificationResult:
        uri_str = raw_secret.strip()
        try:
            parsed = urlparse(uri_str)
        except Exception as exc:
            return VerificationResult(
                status=VerificationStatus.ERROR,
                provider=self.provider,
                error_message=f"Failed to parse database connection string: {exc}",
            )

        scheme = (parsed.scheme or "unknown").lower()
        hostname = parsed.hostname
        port = parsed.port or DEFAULT_PORTS.get(scheme, 5432)
        username = parsed.username
        password = parsed.password
        database_name = parsed.path.lstrip("/") if parsed.path else None

        if not hostname:
            return VerificationResult(
                status=VerificationStatus.UNVERIFIABLE,
                provider=scheme.upper(),
                error_message="Database URI missing valid target hostname",
            )

        identity_str = f"{username}@{hostname}:{port}/{database_name or ''}"

        # Case 1: Redis AUTH & PING canary check
        if scheme == "redis" and password:
            return await self._verify_redis(hostname, port, password, identity_str)

        # Case 2: General TCP Reachability probe (PostgreSQL, MySQL, Mongo)
        return await self._verify_tcp_reachability(
            hostname, port, scheme.upper(), username, identity_str, database_name
        )

    async def _verify_redis(
        self,
        host: str,
        port: int,
        password: str,
        identity_str: str,
    ) -> VerificationResult:
        """Safely probe Redis via AUTH and PING commands with non-destructive guarantees."""
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port),
                timeout=self.default_timeout,
            )
        except (TimeoutError, ConnectionRefusedError, OSError) as exc:
            return VerificationResult(
                status=VerificationStatus.UNVERIFIABLE,
                provider="REDIS",
                identity=identity_str,
                error_message=f"Redis host {host}:{port} unreachable: {exc}",
            )

        try:
            # Send AUTH
            writer.write(f"AUTH {password}\r\n".encode())
            await writer.drain()

            auth_resp = await asyncio.wait_for(reader.readline(), timeout=self.default_timeout)
            auth_text = auth_resp.decode("utf-8", errors="ignore").strip()

            if "+OK" in auth_text:
                # Send PING
                writer.write(b"PING\r\n")
                await writer.drain()
                ping_resp = await asyncio.wait_for(reader.readline(), timeout=self.default_timeout)
                ping_text = ping_resp.decode("utf-8", errors="ignore").strip()

                writer.close()
                await writer.wait_closed()

                return VerificationResult(
                    status=VerificationStatus.VALID,
                    provider="REDIS",
                    identity=identity_str,
                    scopes=["redis_authenticated", "ping_pong_verified"],
                    raw_metadata={"auth_response": auth_text, "ping_response": ping_text},
                )

            writer.close()
            await writer.wait_closed()

            if "-ERR" in auth_text or "-WRONGPASS" in auth_text:
                return VerificationResult(
                    status=VerificationStatus.INVALID,
                    provider="REDIS",
                    identity=identity_str,
                    error_message=f"Redis authentication rejected: {auth_text}",
                )

            return VerificationResult(
                status=VerificationStatus.UNVERIFIABLE,
                provider="REDIS",
                identity=identity_str,
                error_message=f"Unexpected Redis banner: {auth_text}",
            )
        except Exception as exc:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass
            return VerificationResult(
                status=VerificationStatus.UNVERIFIABLE,
                provider="REDIS",
                identity=identity_str,
                error_message=f"Redis socket exchange failed: {exc}",
            )

    async def _verify_tcp_reachability(
        self,
        host: str,
        port: int,
        engine: str,
        username: str | None,
        identity_str: str,
        database_name: str | None,
    ) -> VerificationResult:
        """Check if target database port is open and accepting TCP sessions."""
        try:
            _, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port),
                timeout=self.default_timeout,
            )
            writer.close()
            await writer.wait_closed()

            return VerificationResult(
                status=VerificationStatus.VALID,
                provider=engine,
                identity=identity_str,
                scopes=["tcp_reachable", f"{engine.lower()}_listener"],
                raw_metadata={
                    "host": host,
                    "port": port,
                    "username": username,
                    "database": database_name,
                    "network_state": "LISTENING_OPEN",
                },
            )
        except (TimeoutError, ConnectionRefusedError, OSError) as exc:
            return VerificationResult(
                status=VerificationStatus.UNVERIFIABLE,
                provider=engine,
                identity=identity_str,
                error_message=f"Target database port {host}:{port} unreachable ({exc})",
            )
