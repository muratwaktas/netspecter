"""
NetSpecter AI & Machine Learning Provider Live Verifiers.
Validates OpenAI (sk-), Anthropic (sk-ant-), and HuggingFace (hf_) API keys
against their respective endpoints without executing inference tasks.
Extracts account organizational identity, models access, and token scopes.
"""

from __future__ import annotations

import logging
from typing import Any

import httpx

from netspecter.secrets.verifier.base import BaseSecretVerifier
from netspecter.secrets.verifier.models import VerificationResult, VerificationStatus

logger = logging.getLogger("netspecter.secrets.verifier.ai_providers")


class OpenAIVerifier(BaseSecretVerifier):
    """Active verifier for OpenAI API keys."""

    name = "OpenAI API Key Verifier"
    provider = "OpenAI"
    supported_rules = [
        "OpenAI API Key",
    ]

    async def verify(
        self,
        raw_secret: str,
        context: dict[str, Any] | None = None,
        client: httpx.AsyncClient | None = None,
    ) -> VerificationResult:
        if not client:
            return VerificationResult(
                status=VerificationStatus.ERROR,
                provider=self.provider,
                error_message="Active HTTP client required for OpenAI verification",
            )

        key = raw_secret.strip()
        headers = {
            "Authorization": f"Bearer {key}",
            "User-Agent": "NetSpecter-Verifier/1.0 (+https://github.com/netspecter)",
        }

        try:
            resp = await client.get("https://api.openai.com/v1/models", headers=headers)
        except Exception as exc:
            return VerificationResult(
                status=VerificationStatus.UNVERIFIABLE,
                provider=self.provider,
                error_message=f"Network error contacting OpenAI API: {exc}",
            )

        try:
            data = resp.json()
        except Exception:
            data = {}

        org_header = resp.headers.get("openai-organization")

        if resp.status_code == 200:
            models_list = data.get("data", [])
            model_count = len(models_list)
            return VerificationResult(
                status=VerificationStatus.VALID,
                provider=self.provider,
                organization=org_header,
                identity=f"Active Key ({model_count} models accessible)",
                scopes=["model_inference"],
                raw_metadata={
                    "accessible_models_count": model_count,
                    "organization_id": org_header,
                },
            )

        error_obj = data.get("error", {})
        err_code = error_obj.get("code")
        err_msg = error_obj.get("message", "OpenAI verification failed")

        # Quota exceeded means the key is VALID and active, but has no credits left!
        if resp.status_code == 429 and err_code == "insufficient_quota":
            return VerificationResult(
                status=VerificationStatus.VALID,
                provider=self.provider,
                organization=org_header,
                identity="Valid Key (Quota Exhausted)",
                scopes=["quota_exhausted"],
                raw_metadata={"note": err_msg},
            )

        if resp.status_code == 401:
            if err_code == "account_deactivated":
                return VerificationResult(
                    status=VerificationStatus.REVOKED,
                    provider=self.provider,
                    error_message="OpenAI account deactivated",
                )
            return VerificationResult(
                status=VerificationStatus.INVALID,
                provider=self.provider,
                error_message=f"OpenAI key invalid: {err_msg}",
            )

        if resp.status_code == 429:
            return VerificationResult(
                status=VerificationStatus.RATE_LIMITED,
                provider=self.provider,
                error_message="OpenAI rate limit hit",
            )

        return VerificationResult(
            status=VerificationStatus.UNVERIFIABLE,
            provider=self.provider,
            error_message=f"Unexpected OpenAI response HTTP {resp.status_code}: {err_msg}",
        )


class AnthropicVerifier(BaseSecretVerifier):
    """Active verifier for Anthropic API keys."""

    name = "Anthropic API Key Verifier"
    provider = "Anthropic"
    supported_rules = [
        "Anthropic API Key",
    ]

    def can_verify(self, rule_name: str, raw_secret: str) -> bool:
        return "Anthropic" in rule_name or raw_secret.startswith("sk-ant-")

    async def verify(
        self,
        raw_secret: str,
        context: dict[str, Any] | None = None,
        client: httpx.AsyncClient | None = None,
    ) -> VerificationResult:
        if not client:
            return VerificationResult(
                status=VerificationStatus.ERROR,
                provider=self.provider,
                error_message="Active HTTP client required for Anthropic verification",
            )

        key = raw_secret.strip()
        headers = {
            "x-api-key": key,
            "anthropic-version": "2023-06-01",
            "User-Agent": "NetSpecter-Verifier/1.0 (+https://github.com/netspecter)",
        }

        try:
            resp = await client.get("https://api.anthropic.com/v1/models", headers=headers)
        except Exception as exc:
            return VerificationResult(
                status=VerificationStatus.UNVERIFIABLE,
                provider=self.provider,
                error_message=f"Network error contacting Anthropic API: {exc}",
            )

        if resp.status_code == 200:
            return VerificationResult(
                status=VerificationStatus.VALID,
                provider=self.provider,
                identity="Active Anthropic Claude Key",
                scopes=["claude_models"],
            )

        if resp.status_code == 401:
            return VerificationResult(
                status=VerificationStatus.INVALID,
                provider=self.provider,
                error_message="Anthropic API key rejected: 401 Unauthorized",
            )

        return VerificationResult(
            status=VerificationStatus.UNVERIFIABLE,
            provider=self.provider,
            error_message=f"Unexpected Anthropic response: HTTP {resp.status_code}",
        )


class HuggingFaceVerifier(BaseSecretVerifier):
    """Active verifier for HuggingFace access tokens."""

    name = "HuggingFace Token Verifier"
    provider = "HuggingFace"
    supported_rules = [
        "HuggingFace Access Token",
    ]

    def can_verify(self, rule_name: str, raw_secret: str) -> bool:
        return "HuggingFace" in rule_name or raw_secret.startswith("hf_")

    async def verify(
        self,
        raw_secret: str,
        context: dict[str, Any] | None = None,
        client: httpx.AsyncClient | None = None,
    ) -> VerificationResult:
        if not client:
            return VerificationResult(
                status=VerificationStatus.ERROR,
                provider=self.provider,
                error_message="Active HTTP client required for HuggingFace verification",
            )

        token = raw_secret.strip()
        headers = {
            "Authorization": f"Bearer {token}",
            "User-Agent": "NetSpecter-Verifier/1.0 (+https://github.com/netspecter)",
        }

        try:
            resp = await client.get("https://huggingface.co/api/whoami-v2", headers=headers)
        except Exception as exc:
            return VerificationResult(
                status=VerificationStatus.UNVERIFIABLE,
                provider=self.provider,
                error_message=f"Network error contacting HuggingFace API: {exc}",
            )

        if resp.status_code == 200:
            try:
                data = resp.json()
            except Exception:
                data = {}

            username = data.get("name")
            user_type = data.get("type", "user")
            orgs: list[str] = [
                str(o["name"])
                for o in data.get("orgs", [])
                if isinstance(o, dict) and o.get("name")
            ]
            role = data.get("auth", {}).get("accessToken", {}).get("role")

            scopes = [role] if role else []

            return VerificationResult(
                status=VerificationStatus.VALID,
                provider=self.provider,
                identity=f"{username} ({user_type})",
                organization=", ".join(orgs) if orgs else None,
                scopes=scopes,
                raw_metadata=data,
            )

        if resp.status_code == 401:
            return VerificationResult(
                status=VerificationStatus.INVALID,
                provider=self.provider,
                error_message="HuggingFace token rejected: 401 Unauthorized",
            )

        return VerificationResult(
            status=VerificationStatus.UNVERIFIABLE,
            provider=self.provider,
            error_message=f"Unexpected HuggingFace response: HTTP {resp.status_code}",
        )
