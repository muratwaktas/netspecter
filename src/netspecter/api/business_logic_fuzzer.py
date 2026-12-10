"""
NetSpecter APISpecter: Business Logic & Race Condition Fuzzer.
Detects OWASP API6:2023 Unrestricted Access to Sensitive Business Flows,
CWE-362 Concurrency Race Conditions, Numeric Boundary Manipulation (Negative/Zero),
and Multi-Step Workflow State Bypass.
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any

import httpx

from netspecter.api.models import ApiEndpoint
from netspecter.api.stateful_models import ApiAuthContext, BusinessLogicFinding
from netspecter.core.models import RiskSeverity

logger = logging.getLogger("netspecter.api.business_logic_fuzzer")


class BusinessLogicFuzzer:
    """Fuzzer evaluating business logic integrity, concurrency limits, and state invariants."""

    async def audit_concurrency_race(
        self,
        base_url: str,
        endpoint: ApiEndpoint,
        client: httpx.AsyncClient,
        auth_ctx: ApiAuthContext,
        payload: dict[str, Any] | None = None,
        concurrency: int = 10,
    ) -> list[BusinessLogicFinding]:
        """
        Execute parallel burst requests to detect race conditions in one-time actions (e.g. coupon redemption).

        Args:
            base_url: Target base URL.
            endpoint: Candidate sensitive business workflow endpoint.
            client: Preconfigured HTTP client.
            auth_ctx: Caller credentials.
            payload: Request JSON payload (e.g. {"coupon_code": "DISCOUNT50"}).
            concurrency: Number of concurrent burst requests (default: 10).

        Returns:
            List of confirmed BusinessLogicFindings.
        """
        findings: list[BusinessLogicFinding] = []
        url = f"{base_url.rstrip('/')}/{endpoint.path.lstrip('/')}"
        headers = auth_ctx.get_headers()
        json_body = payload or {"code": "ONE_TIME_USE_VOUCHER_2026", "amount": 100}

        async def _single_request() -> int:
            try:
                resp = await client.request(
                    method=endpoint.method.upper(),
                    url=url,
                    headers=headers,
                    json=json_body,
                    timeout=6.0,
                )
                return resp.status_code
            except Exception:
                return 500

        # Dispatch burst simultaneously using asyncio.gather
        tasks = [_single_request() for _ in range(concurrency)]
        status_codes = await asyncio.gather(*tasks)

        successful_redemptions = sum(1 for code in status_codes if code in (200, 201, 202))

        # In a strictly synchronized business flow, a one-time coupon/action should only succeed once
        if successful_redemptions > 1:
            findings.append(
                BusinessLogicFinding(
                    endpoint=endpoint.path,
                    attack_vector="CONCURRENT_RACE_CONDITION",
                    concurrent_requests=concurrency,
                    successful_executions=successful_redemptions,
                    severity=RiskSeverity.HIGH,
                    details=(
                        f"Concurrency race condition detected on '{endpoint.method} {endpoint.path}'. "
                        f"{successful_redemptions} out of {concurrency} simultaneous requests succeeded, "
                        "violating single-use transaction atomicity."
                    ),
                    evidence=f"HTTP Status Codes: {status_codes}. Success count: {successful_redemptions}",
                    remediation=(
                        "Enforce database transaction locks (SELECT ... FOR UPDATE), distributed Redis locks "
                        "(Redlock), or idempotent idempotency-keys to prevent concurrent double-spending."
                    ),
                )
            )

        return findings

    async def audit_numeric_boundary_tampering(
        self,
        base_url: str,
        endpoint: ApiEndpoint,
        client: httpx.AsyncClient,
        auth_ctx: ApiAuthContext,
    ) -> list[BusinessLogicFinding]:
        """
        Test whether endpoint accepts negative quantities or zero values in financial transactions.
        """
        findings: list[BusinessLogicFinding] = []
        url = f"{base_url.rstrip('/')}/{endpoint.path.lstrip('/')}"
        headers = auth_ctx.get_headers()

        test_payloads = [
            (
                {"quantity": -1, "item_id": 101},
                "NEGATIVE_QUANTITY",
                "Negative item quantity accepted",
            ),
            (
                {"price": 0.0, "amount": 0.0},
                "ZERO_PRICE_TAMPERING",
                "Zero dollar transaction accepted",
            ),
            (
                {"discount": 150.0},
                "EXCESSIVE_DISCOUNT_OVERFLOW",
                "Discount exceeding 100% accepted",
            ),
        ]

        for payload, vector_name, desc in test_payloads:
            try:
                resp = await client.request(
                    method=endpoint.method.upper(),
                    url=url,
                    headers=headers,
                    json=payload,
                    timeout=5.0,
                )
                if resp.status_code in (200, 201):
                    findings.append(
                        BusinessLogicFinding(
                            endpoint=endpoint.path,
                            attack_vector=vector_name,
                            concurrent_requests=1,
                            successful_executions=1,
                            severity=RiskSeverity.HIGH,
                            details=f"{desc} on '{endpoint.method} {endpoint.path}'. Server accepted payload: {payload}.",
                            evidence=f"HTTP {resp.status_code}. Response: {resp.text[:300]}",
                            remediation="Validate business constraints: Require quantity > 0 and amount >= min_value in DTO schemas.",
                        )
                    )
            except Exception as ex:
                logger.debug("Numeric tampering probe error: %s", ex)

        return findings

    def simulate_race_condition(
        self,
        endpoint: ApiEndpoint,
        concurrency: int = 10,
        successful_executions: int = 4,
    ) -> list[BusinessLogicFinding]:
        """Simulate race condition outcome for offline test validation."""
        findings: list[BusinessLogicFinding] = []
        if successful_executions > 1:
            findings.append(
                BusinessLogicFinding(
                    endpoint=endpoint.path,
                    attack_vector="CONCURRENT_RACE_CONDITION",
                    concurrent_requests=concurrency,
                    successful_executions=successful_executions,
                    severity=RiskSeverity.HIGH,
                    details=f"Simulated test: {successful_executions}/{concurrency} parallel requests succeeded.",
                    evidence=f"Simulated successes: {successful_executions}",
                    remediation="Use optimistic locking or Redis distributed mutex locks.",
                )
            )
        return findings
