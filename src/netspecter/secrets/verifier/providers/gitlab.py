"""
NetSpecter GitLab Personal Access Token Live Verifier.
Validates GitLab tokens (glpat-) against the GitLab API (GET /api/v4/user).
Extracts account username, admin privileges, and state.
"""

from __future__ import annotations

import logging
from typing import Any

import httpx

from netspecter.secrets.verifier.base import BaseSecretVerifier
from netspecter.secrets.verifier.models import VerificationResult, VerificationStatus

logger = logging.getLogger("netspecter.secrets.verifier.gitlab")


class GitLabSecretVerifier(BaseSecretVerifier):
    """Active verifier for GitLab personal access tokens."""

    name = "GitLab Token Verifier"
    provider = "GitLab"
    supported_rules = [
        "GitLab Personal Access Token",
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
                error_message="Active HTTP client required for GitLab verification",
            )

        token = raw_secret.strip()
        headers = {
            "PRIVATE-TOKEN": token,
            "User-Agent": "NetSpecter-Verifier/1.0 (+https://github.com/netspecter)",
            "Accept": "application/json",
        }

        try:
            resp = await client.get("https://gitlab.com/api/v4/user", headers=headers)
        except Exception as exc:
            return VerificationResult(
                status=VerificationStatus.UNVERIFIABLE,
                provider=self.provider,
                error_message=f"Network error contacting GitLab API: {exc}",
            )

        if resp.status_code == 200:
            try:
                data = resp.json()
            except Exception:
                data = {}

            username = data.get("username")
            user_id = str(data.get("id")) if data.get("id") else None
            is_admin = data.get("is_admin", False)
            state = data.get("state", "active")
            bot = data.get("bot", False)

            scopes = []
            if is_admin:
                scopes.append("admin_mode")
            if bot:
                scopes.append("bot_account")

            return VerificationResult(
                status=VerificationStatus.VALID,
                provider=self.provider,
                account_id=user_id,
                identity=f"{username} ({state})",
                scopes=scopes,
                raw_metadata={
                    "username": username,
                    "name": data.get("name"),
                    "email": data.get("email"),
                    "state": state,
                    "is_admin": is_admin,
                    "can_create_group": data.get("can_create_group"),
                    "can_create_project": data.get("can_create_project"),
                },
            )

        if resp.status_code == 401:
            return VerificationResult(
                status=VerificationStatus.INVALID,
                provider=self.provider,
                error_message="GitLab token rejected: 401 Unauthorized",
            )

        if resp.status_code == 403:
            return VerificationResult(
                status=VerificationStatus.REVOKED,
                provider=self.provider,
                error_message="GitLab token revoked or blocked: 403 Forbidden",
            )

        return VerificationResult(
            status=VerificationStatus.UNVERIFIABLE,
            provider=self.provider,
            error_message=f"Unexpected GitLab response code: {resp.status_code}",
        )
