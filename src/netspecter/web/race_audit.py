"""
NetSpecter Enterprise Concurrency & Race Condition Auditor.
Executes synchronized multi-request bursts to detect Time-of-Check to Time-of-Use (TOCTOU),
concurrency limit-overrun, single-use token exhaustion bypass, and sub-state race conditions.
Inspired by PortSwigger Research ("Smashing the state machine: web race conditions").
Standardized against CWE-362 and OWASP A04:2021 (Insecure Design).
"""

from __future__ import annotations

import asyncio
import logging
import re
from typing import Any
from urllib.parse import parse_qs, urlparse

import httpx

from netspecter.core.models import RiskSeverity, WebFinding

logger = logging.getLogger("netspecter.web.race_audit")

# Parameters and endpoint routes indicating high risk for race conditions
RACE_SENSITIVE_KEYWORDS = frozenset(
    {
        "coupon",
        "promo",
        "voucher",
        "discount",
        "redeem",
        "gift",
        "transfer",
        "withdraw",
        "pay",
        "checkout",
        "vote",
        "like",
        "invite",
        "claim",
        "bonus",
        "reward",
        "credit",
        "points",
    }
)

SUCCESS_INDICATORS = [
    re.compile(
        r"(?:success|applied|redeemed|confirmed|transferred|completed|approved|accepted)",
        re.IGNORECASE,
    ),
    re.compile(r"(?:\"status\":\s*\"(?:ok|success)\"|\"success\":\s*true)", re.IGNORECASE),
]

ERROR_OR_EXHAUSTED_INDICATORS = [
    re.compile(
        r"(?:already used|expired|invalid|insufficient|limit exceeded|rate limit|too many|exhausted)",
        re.IGNORECASE,
    ),
    re.compile(r"(?:\"status\":\s*\"(?:error|failed)\"|\"success\":\s*false)", re.IGNORECASE),
]


def _is_operation_success(response: httpx.Response) -> bool:
    """Evaluates whether an HTTP response indicates a successful state-changing transaction."""
    if response.status_code not in (200, 201, 202):
        return False
    text = response.text.lower()
    if any(p.search(text) for p in ERROR_OR_EXHAUSTED_INDICATORS):
        return False
    if any(p.search(text) for p in SUCCESS_INDICATORS):
        return True
    return len(text) > 20


async def audit_race_condition(
    client: httpx.AsyncClient,
    target_url: str,
    method: str = "POST",
    headers: dict[str, str] | None = None,
    data: dict[str, Any] | None = None,
    json_data: dict[str, Any] | None = None,
    burst_size: int = 10,
    expected_max_success: int = 1,
) -> list[WebFinding]:
    """
    Executes a synchronized burst of concurrent asynchronous requests
    to evaluate whether the target endpoint is vulnerable to concurrency limit-overrun.
    """
    findings: list[WebFinding] = []
    parsed = urlparse(target_url)

    # Inspect if URL path or query parameters appear race-sensitive
    path_lower = parsed.path.lower()
    query_params = parse_qs(parsed.query)
    all_terms = set(path_lower.replace("/", " ").replace("-", " ").replace("_", " ").split())
    all_terms.update(k.lower() for k in query_params)

    is_sensitive_target = any(term in RACE_SENSITIVE_KEYWORDS for term in all_terms)
    if not is_sensitive_target and not (data or json_data):
        # If not obviously a transaction endpoint and no custom payload, return empty
        return findings

    start_gate = asyncio.Event()

    async def _send_synced_request() -> httpx.Response | None:
        await start_gate.wait()
        try:
            return await client.request(
                method=method,
                url=target_url,
                headers=headers,
                data=data,
                json=json_data,
            )
        except (httpx.RequestError, httpx.TimeoutException) as exc:
            logger.debug("Race condition burst probe encountered error: %s", exc)
            return None

    # Spawn burst workers
    tasks = [asyncio.create_task(_send_synced_request()) for _ in range(burst_size)]

    # Brief yield to allow all coroutines to queue up on the gate
    await asyncio.sleep(0.01)

    # Release gate: all requests fire simultaneously
    start_gate.set()

    results = await asyncio.gather(*tasks, return_exceptions=True)
    valid_responses: list[httpx.Response] = [r for r in results if isinstance(r, httpx.Response)]

    if len(valid_responses) < 2:
        return findings

    # Count successful operations
    success_responses = [r for r in valid_responses if _is_operation_success(r)]
    success_count = len(success_responses)

    if success_count > expected_max_success:
        status_dist = {
            r.status_code: sum(1 for x in valid_responses if x.status_code == r.status_code)
            for r in valid_responses
        }
        findings.append(
            WebFinding(
                title="Race Condition / Concurrency Limit-Overrun (TOCTOU)",
                severity=RiskSeverity.HIGH,
                category="Race Conditions",
                cwe_id="CWE-362",
                owasp_tag="A04:2021-Insecure Design",
                description=(
                    f"A concurrency limit-overrun vulnerability was identified at '{target_url}'. "
                    f"Out of {burst_size} synchronized concurrent requests, {success_count} requests were successfully "
                    f"processed and accepted, exceeding the allowable limit of {expected_max_success}. "
                    "This enables an adversary to multiply single-use promotions, duplicate financial transactions, "
                    "or bypass quota and rate-limiting enforcement."
                ),
                endpoint=target_url,
                parameter=method,
                evidence=(
                    f"Burst Size: {burst_size} concurrent requests\n"
                    f"Allowed Success Limit: {expected_max_success}\n"
                    f"Observed Successful Operations: {success_count}\n"
                    f"Response Status Distribution: {status_dist}\n"
                    f"Sample Success Body: {success_responses[0].text[:180]}"
                ),
                remediation=(
                    "1. Enforce atomic database operations using explicit row-level locking (e.g. 'SELECT FOR UPDATE').\n"
                    "2. Implement distributed synchronization primitives (e.g. Redis Redlock or database advisory locks).\n"
                    "3. Mandate cryptographic idempotency keys on all state-changing financial and balance operations."
                ),
            )
        )

    return findings
