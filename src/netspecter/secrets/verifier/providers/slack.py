"""
NetSpecter Slack Credentials Live Verifier.
Safely tests Slack Bot/User tokens (xoxb-, xoxp-) via auth.test, and
non-destructively verifies Slack Incoming Webhooks without posting messages.
Extracts team identity, bot user, and authorized OAuth scopes.
"""

from __future__ import annotations

import logging
from typing import Any

import httpx

from netspecter.secrets.verifier.base import BaseSecretVerifier
from netspecter.secrets.verifier.models import VerificationResult, VerificationStatus

logger = logging.getLogger("netspecter.secrets.verifier.slack")


class SlackSecretVerifier(BaseSecretVerifier):
    """Active verifier for Slack OAuth bot/user tokens and incoming webhooks."""

    name = "Slack Credential Verifier"
    provider = "Slack"
    supported_rules = [
        "Slack Bot Token",
        "Slack Incoming Webhook",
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
                error_message="Active HTTP client required for Slack verification",
            )

        secret = raw_secret.strip()

        # Case 1: Slack Incoming Webhook URL
        if secret.startswith("https://hooks.slack.com/"):
            return await self._verify_webhook(secret, client)

        # Case 2: Slack OAuth Token (xoxb-, xoxp-, etc.)
        return await self._verify_token(secret, client)

    async def _verify_token(self, token: str, client: httpx.AsyncClient) -> VerificationResult:
        headers = {
            "Authorization": f"Bearer {token}",
            "User-Agent": "NetSpecter-Verifier/1.0 (+https://github.com/netspecter)",
        }

        try:
            resp = await client.post("https://slack.com/api/auth.test", headers=headers)
        except Exception as exc:
            return VerificationResult(
                status=VerificationStatus.UNVERIFIABLE,
                provider=self.provider,
                error_message=f"Network error contacting Slack auth.test: {exc}",
            )

        try:
            data = resp.json()
        except Exception:
            data = {}

        is_ok = data.get("ok", False)
        if is_ok:
            user = data.get("user")
            user_id = data.get("user_id")
            team = data.get("team")
            team_id = data.get("team_id")
            bot_id = data.get("bot_id")
            url = data.get("url")

            scopes_header = resp.headers.get("x-oauth-scopes", "")
            scopes = [s.strip() for s in scopes_header.split(",") if s.strip()]

            identity_str = f"{user} @ {team}" if user and team else (user or team)

            return VerificationResult(
                status=VerificationStatus.VALID,
                provider=self.provider,
                account_id=user_id or bot_id,
                identity=identity_str,
                scopes=scopes,
                organization=team,
                raw_metadata={
                    "user": user,
                    "user_id": user_id,
                    "team": team,
                    "team_id": team_id,
                    "bot_id": bot_id,
                    "workspace_url": url,
                },
            )

        error_reason = data.get("error", "unknown_error")
        if error_reason in ("token_revoked", "account_inactive", "token_expired"):
            return VerificationResult(
                status=VerificationStatus.REVOKED,
                provider=self.provider,
                error_message=f"Slack token revoked or inactive ({error_reason})",
            )
        elif error_reason in ("invalid_auth", "not_authed"):
            return VerificationResult(
                status=VerificationStatus.INVALID,
                provider=self.provider,
                error_message=f"Invalid Slack token credentials ({error_reason})",
            )
        elif error_reason == "ratelimited":
            return VerificationResult(
                status=VerificationStatus.RATE_LIMITED,
                provider=self.provider,
                error_message="Slack API rate limit encountered",
            )

        return VerificationResult(
            status=VerificationStatus.UNVERIFIABLE,
            provider=self.provider,
            error_message=f"Slack auth.test rejected: {error_reason}",
        )

    async def _verify_webhook(
        self, webhook_url: str, client: httpx.AsyncClient
    ) -> VerificationResult:
        """
        Non-destructively probe webhook endpoint.
        Sends an empty JSON payload so NO message is posted to channels.
        - Active webhook returns 400 'no_text' or 'invalid_payload'.
        - Dead/revoked webhook returns 404 'invalid_token' or 'channel_not_found'.
        """
        try:
            resp = await client.post(
                webhook_url,
                json={},
                headers={"User-Agent": "NetSpecter-Verifier/1.0"},
            )
        except Exception as exc:
            return VerificationResult(
                status=VerificationStatus.UNVERIFIABLE,
                provider=self.provider,
                error_message=f"Failed to reach Slack webhook endpoint: {exc}",
            )

        text = resp.text.strip().lower()

        # Active webhook signature
        if resp.status_code == 400 and ("no_text" in text or "invalid_payload" in text):
            # Parse workspace team hint from URL if present
            url_parts = webhook_url.split("/")
            team_hint = url_parts[4] if len(url_parts) >= 5 else None

            return VerificationResult(
                status=VerificationStatus.VALID,
                provider=self.provider,
                account_id=team_hint,
                identity="Active Incoming Webhook Endpoint",
                scopes=["incoming-webhook"],
                raw_metadata={"webhook_url_masked": webhook_url[:35] + "..."},
            )

        if resp.status_code == 404 or "invalid_token" in text or "channel_not_found" in text:
            return VerificationResult(
                status=VerificationStatus.REVOKED,
                provider=self.provider,
                error_message="Slack webhook revoked or destination channel deleted (HTTP 404)",
            )

        return VerificationResult(
            status=VerificationStatus.UNVERIFIABLE,
            provider=self.provider,
            error_message=f"Ambiguous webhook response: HTTP {resp.status_code} ({text[:50]})",
        )
