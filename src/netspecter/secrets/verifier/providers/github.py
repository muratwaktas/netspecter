"""
NetSpecter GitHub Token Live Verifier.
Validates GitHub classic personal access tokens (ghp_), fine-grained tokens (github_pat_),
and OAuth tokens against the official GitHub REST API (GET /user).
Extracts user identity, account tier, and authorized OAuth scopes.
"""

from __future__ import annotations

import logging
from typing import Any

import httpx

from netspecter.secrets.verifier.base import BaseSecretVerifier
from netspecter.secrets.verifier.models import VerificationResult, VerificationStatus

logger = logging.getLogger("netspecter.secrets.verifier.github")


class GitHubSecretVerifier(BaseSecretVerifier):
    """Active verifier for GitHub personal access and fine-grained tokens."""

    name = "GitHub Token Verifier"
    provider = "GitHub"
    supported_rules = [
        "GitHub Personal Access Token (Classic)",
        "GitHub Fine-Grained Personal Access Token",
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
                error_message="Active HTTP client required for GitHub verification",
            )

        token = raw_secret.strip()
        auth_header = f"Bearer {token}" if token.startswith("github_pat_") else f"token {token}"
        headers = {
            "Authorization": auth_header,
            "User-Agent": "NetSpecter-Verifier/1.0 (+https://github.com/netspecter)",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }

        try:
            resp = await client.get("https://api.github.com/user", headers=headers)
        except Exception as exc:
            return VerificationResult(
                status=VerificationStatus.UNVERIFIABLE,
                provider=self.provider,
                error_message=f"Network error contacting GitHub API: {exc}",
            )

        # Rate limited
        remaining = resp.headers.get("x-ratelimit-remaining")
        if resp.status_code == 403 and remaining == "0":
            return VerificationResult(
                status=VerificationStatus.RATE_LIMITED,
                provider=self.provider,
                error_message="GitHub API rate limit exhausted for token IP",
            )

        # Valid token
        if resp.status_code == 200:
            try:
                data = resp.json()
            except Exception:
                data = {}

            login = data.get("login")
            user_id = str(data.get("id")) if data.get("id") else None
            email = data.get("email")
            account_type = data.get("type", "User")
            plan_name = (
                data.get("plan", {}).get("name") if isinstance(data.get("plan"), dict) else None
            )

            # Extract scopes from x-oauth-scopes header
            scopes_header = resp.headers.get("x-oauth-scopes", "")
            scopes = [s.strip() for s in scopes_header.split(",") if s.strip()]

            identity_str = f"{login} ({account_type})" if login else user_id

            return VerificationResult(
                status=VerificationStatus.VALID,
                provider=self.provider,
                account_id=user_id,
                identity=identity_str,
                scopes=scopes,
                organization=plan_name,
                raw_metadata={
                    "login": login,
                    "email": email,
                    "two_factor_authentication": data.get("two_factor_authentication"),
                    "site_admin": data.get("site_admin", False),
                    "public_repos": data.get("public_repos"),
                    "total_private_repos": data.get("total_private_repos"),
                },
            )

        # Invalid or revoked token
        if resp.status_code == 401:
            try:
                msg = resp.json().get("message", "Bad credentials")
            except Exception:
                msg = "Unauthorized"

            return VerificationResult(
                status=VerificationStatus.REVOKED
                if "revoked" in msg.lower()
                else VerificationStatus.INVALID,
                provider=self.provider,
                error_message=f"GitHub token rejected (HTTP 401: {msg})",
            )

        return VerificationResult(
            status=VerificationStatus.UNVERIFIABLE,
            provider=self.provider,
            error_message=f"Unexpected GitHub API response code: {resp.status_code}",
        )
