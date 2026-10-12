"""
NetSpecter Base Secret Verifier Interface.
Provides the abstract base class and common execution harness for safe, read-only,
non-destructive live credential validation against cloud, SaaS, and API providers.
"""

from __future__ import annotations

import logging
import time
from abc import ABC, abstractmethod
from typing import Any

import httpx

from netspecter.core.http import create_http_client
from netspecter.secrets.verifier.models import VerificationResult, VerificationStatus

logger = logging.getLogger("netspecter.secrets.verifier.base")


class BaseSecretVerifier(ABC):
    """
    Abstract contract for active credential verifiers.
    All implementations MUST perform strictly read-only, non-destructive canary requests.
    """

    name: str = "Base Verifier"
    provider: str = "Generic Provider"
    supported_rules: list[str] = []
    default_timeout: float = 6.0

    def can_verify(self, rule_name: str, raw_secret: str) -> bool:
        """Determines if this verifier is qualified to audit the given rule and token."""
        if self.supported_rules and rule_name not in self.supported_rules:
            return False
        return bool(raw_secret and len(raw_secret.strip()) >= 8)

    @abstractmethod
    async def verify(
        self,
        raw_secret: str,
        context: dict[str, Any] | None = None,
        client: httpx.AsyncClient | None = None,
    ) -> VerificationResult:
        """
        Execute active live verification probe against provider API.

        Args:
            raw_secret: Plaintext token, key, or connection string to verify.
            context: Optional context metadata (surrounding lines, source URL, pair keys).
            client: Optional pre-configured httpx.AsyncClient (e.g. for mock testing or proxying).

        Returns:
            VerificationResult detailing active status, identity attribution, and granted scopes.
        """
        raise NotImplementedError

    async def _safe_execute(
        self,
        raw_secret: str,
        context: dict[str, Any] | None = None,
        client: httpx.AsyncClient | None = None,
    ) -> VerificationResult:
        """Wrapper ensuring standardized timing, error handling, and timeout safeguards."""
        start = time.perf_counter()
        owns_client = client is None

        active_client = client or create_http_client(
            timeout=self.default_timeout,
            http2=True,
            max_retries=1,
        )

        try:
            if owns_client:
                async with active_client:
                    res = await self.verify(raw_secret, context=context, client=active_client)
            else:
                res = await self.verify(raw_secret, context=context, client=active_client)

            elapsed_ms = (time.perf_counter() - start) * 1000.0
            if res.response_time_ms <= 0.0:
                res.response_time_ms = round(elapsed_ms, 2)
            return res

        except httpx.TimeoutException as exc:
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            logger.debug("%s timed out verifying secret: %s", self.name, exc)
            return VerificationResult(
                status=VerificationStatus.UNVERIFIABLE,
                provider=self.provider,
                response_time_ms=round(elapsed_ms, 2),
                error_message=f"Request timed out after {self.default_timeout}s",
            )
        except httpx.ConnectError as exc:
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            logger.debug("%s connection error: %s", self.name, exc)
            return VerificationResult(
                status=VerificationStatus.UNVERIFIABLE,
                provider=self.provider,
                response_time_ms=round(elapsed_ms, 2),
                error_message=f"Connection failure: {exc}",
            )
        except Exception as exc:
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            logger.warning("%s unexpected verification error: %s", self.name, exc, exc_info=True)
            return VerificationResult(
                status=VerificationStatus.ERROR,
                provider=self.provider,
                response_time_ms=round(elapsed_ms, 2),
                error_message=str(exc),
            )
