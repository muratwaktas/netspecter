"""
NetSpecter Secret Verifier Central Registry & Dispatcher.
Coordinates active live credential verifiers, routes detected secret findings
to appropriate provider plugins, and executes high-concurrency batch validations.
"""

from __future__ import annotations

import asyncio
import logging
from typing import TYPE_CHECKING, Any

import httpx

from netspecter.core.http import create_http_client
from netspecter.core.models import RiskSeverity
from netspecter.secrets.verifier.base import BaseSecretVerifier
from netspecter.secrets.verifier.models import VerificationStatus

if TYPE_CHECKING:
    from netspecter.secrets.models import SecretFinding
from netspecter.secrets.verifier.providers.ai_providers import (
    AnthropicVerifier,
    HuggingFaceVerifier,
    OpenAIVerifier,
)
from netspecter.secrets.verifier.providers.aws import AWSSecretVerifier
from netspecter.secrets.verifier.providers.database import DatabaseURISecretVerifier
from netspecter.secrets.verifier.providers.github import GitHubSecretVerifier
from netspecter.secrets.verifier.providers.gitlab import GitLabSecretVerifier
from netspecter.secrets.verifier.providers.slack import SlackSecretVerifier
from netspecter.secrets.verifier.providers.stripe import StripeSecretVerifier

logger = logging.getLogger("netspecter.secrets.verifier.registry")


class SecretVerifierRegistry:
    """Manages active credential verifiers and orchestrates live verification campaigns."""

    def __init__(self, verifiers: list[BaseSecretVerifier] | None = None) -> None:
        self.verifiers: list[BaseSecretVerifier] = (
            verifiers
            if verifiers is not None
            else [
                GitHubSecretVerifier(),
                GitLabSecretVerifier(),
                SlackSecretVerifier(),
                StripeSecretVerifier(),
                OpenAIVerifier(),
                AnthropicVerifier(),
                HuggingFaceVerifier(),
                AWSSecretVerifier(),
                DatabaseURISecretVerifier(),
            ]
        )

    def register(self, verifier: BaseSecretVerifier) -> None:
        """Register a custom secret verifier into the dispatch pipeline."""
        self.verifiers.append(verifier)

    def get_verifier_for(self, rule_name: str, raw_secret: str) -> BaseSecretVerifier | None:
        """Locates the first verifier matching the rule signature and secret token."""
        for v in self.verifiers:
            if v.can_verify(rule_name, raw_secret):
                return v
        return None

    async def verify_finding(
        self,
        finding: SecretFinding,
        client: httpx.AsyncClient | None = None,
    ) -> SecretFinding:
        """
        Actively verifies an individual SecretFinding against live provider endpoints.
        Elevates severity to CRITICAL upon valid confirmation.
        """
        verifier = self.get_verifier_for(finding.rule_name, finding.raw_secret)
        if not verifier:
            finding.is_verified = False
            finding.verification_status = VerificationStatus.UNVERIFIABLE
            return finding

        context: dict[str, Any] = {
            "snippet": finding.context_snippet,
            "source_url": finding.source_url,
            "rule_name": finding.rule_name,
            "line_number": finding.line_number,
        }

        result = await verifier._safe_execute(
            raw_secret=finding.raw_secret,
            context=context,
            client=client,
        )

        finding.is_verified = True
        finding.verification_status = result.status
        finding.verification_details = result

        if result.status == VerificationStatus.VALID:
            # Verified operational credential leak -> Maximum severity escalation
            finding.severity = RiskSeverity.CRITICAL
            finding.description = (
                f"[LIVE VERIFIED] {finding.description} "
                f"Attributed Identity: {result.identity or 'Confirmed Operational'}."
            )
            if result.scopes:
                finding.description += f" Active Scopes: [{', '.join(result.scopes)}]."

            finding.remediation = (
                f"🚨 IMMEDIATE ACTION REQUIRED: This credential is confirmed active and operational. "
                f"Revoke {finding.rule_name} immediately in {result.provider} administrative console "
                f"and audit access logs for unauthorized activity."
            )

        return finding

    async def verify_findings_batch(
        self,
        findings: list[SecretFinding],
        concurrency: int = 5,
        client: httpx.AsyncClient | None = None,
    ) -> list[SecretFinding]:
        """
        Concurrently executes live verification across a collection of discovered secrets.
        Ensures bounded parallel network requests.
        """
        if not findings:
            return []

        owns_client = client is None
        active_client = client or create_http_client(timeout=8.0, http2=True, max_retries=1)

        semaphore = asyncio.Semaphore(max(1, concurrency))

        async def _worker(f: SecretFinding) -> SecretFinding:
            async with semaphore:
                return await self.verify_finding(f, client=active_client)

        try:
            if owns_client:
                async with active_client:
                    tasks = [_worker(f) for f in findings]
                    verified_findings = await asyncio.gather(*tasks)
            else:
                tasks = [_worker(f) for f in findings]
                verified_findings = await asyncio.gather(*tasks)
            return list(verified_findings)
        except Exception as exc:
            logger.error("Error during batch secret verification: %s", exc, exc_info=True)
            return findings


_DEFAULT_REGISTRY: SecretVerifierRegistry | None = None


def get_default_registry() -> SecretVerifierRegistry:
    """Retrieve singleton instance of SecretVerifierRegistry."""
    global _DEFAULT_REGISTRY
    if _DEFAULT_REGISTRY is None:
        _DEFAULT_REGISTRY = SecretVerifierRegistry()
    return _DEFAULT_REGISTRY
