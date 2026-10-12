"""
NetSpecter Stripe API Key Live Verifier.
Safely validates live Stripe secret keys (sk_live_) and restricted keys (rk_live_)
against the Stripe Balance API (GET /v1/balance).
Extracts livemode status, currency ledger, and permission level.
"""

from __future__ import annotations

import logging
from typing import Any

import httpx

from netspecter.secrets.verifier.base import BaseSecretVerifier
from netspecter.secrets.verifier.models import VerificationResult, VerificationStatus

logger = logging.getLogger("netspecter.secrets.verifier.stripe")


class StripeSecretVerifier(BaseSecretVerifier):
    """Active verifier for Stripe live secret and restricted API keys."""

    name = "Stripe Key Verifier"
    provider = "Stripe"
    supported_rules = [
        "Stripe Live Secret Key",
        "Stripe Live Restricted Key",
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
                error_message="Active HTTP client required for Stripe verification",
            )

        key = raw_secret.strip()
        headers = {
            "Authorization": f"Bearer {key}",
            "User-Agent": "NetSpecter-Verifier/1.0 (+https://github.com/netspecter)",
        }

        # Step 1: Probe GET /v1/balance
        try:
            resp = await client.get("https://api.stripe.com/v1/balance", headers=headers)
        except Exception as exc:
            return VerificationResult(
                status=VerificationStatus.UNVERIFIABLE,
                provider=self.provider,
                error_message=f"Network error contacting Stripe API: {exc}",
            )

        try:
            data = resp.json()
        except Exception:
            data = {}

        if resp.status_code == 200:
            livemode = data.get("livemode", True)
            currencies = []
            for item in data.get("available", []):
                if isinstance(item, dict) and "currency" in item:
                    currencies.append(item["currency"].upper())

            scopes = ["live_read_write"] if livemode else ["test_mode"]
            identity_str = (
                f"Live Account ({', '.join(currencies) or 'Active'})"
                if livemode
                else "Test Account"
            )

            return VerificationResult(
                status=VerificationStatus.VALID,
                provider=self.provider,
                identity=identity_str,
                scopes=scopes,
                raw_metadata={
                    "livemode": livemode,
                    "currencies": currencies,
                    "key_type": "restricted" if key.startswith("rk_") else "secret",
                },
            )

        error_obj = data.get("error", {})
        err_code = error_obj.get("code")
        err_msg = error_obj.get("message", "Stripe verification failed")

        # In Stripe, if a restricted key does not have balance permission,
        # it returns 403 with permission error - meaning the key is authenticated and VALID!
        if (
            resp.status_code == 403
            or "permission" in err_msg.lower()
            or err_code == "permission_denied"
        ):
            return VerificationResult(
                status=VerificationStatus.VALID,
                provider=self.provider,
                identity="Restricted Live API Key",
                scopes=["restricted_permission"],
                raw_metadata={"note": err_msg},
            )

        # Invalid key
        if resp.status_code == 401 or "invalid api key" in err_msg.lower():
            return VerificationResult(
                status=VerificationStatus.INVALID,
                provider=self.provider,
                error_message=f"Stripe API key rejected (401: {err_msg})",
            )

        # Rate limited
        if resp.status_code == 429:
            return VerificationResult(
                status=VerificationStatus.RATE_LIMITED,
                provider=self.provider,
                error_message="Stripe rate limit exceeded",
            )

        return VerificationResult(
            status=VerificationStatus.UNVERIFIABLE,
            provider=self.provider,
            error_message=f"Unexpected Stripe response HTTP {resp.status_code}: {err_msg}",
        )
