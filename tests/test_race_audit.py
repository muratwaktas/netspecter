"""
Comprehensive Unit Tests for NetSpecter Concurrency & Race Condition Auditor.
Validates Time-of-Check to Time-of-Use (TOCTOU) synchronized burst probing,
limit-overrun heuristics, Chain 16 correlation, and executive report dossiers.
"""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest

from netspecter.core.models import NetSpecterReport, RiskSeverity, WebFinding
from netspecter.exploit.chaining import VulnerabilityChainingEngine
from netspecter.reporting.executive import generate_executive_report
from netspecter.web.race_audit import _is_operation_success, audit_race_condition


def test_is_operation_success_heuristics():
    # 1. Successful operations
    resp_ok = MagicMock(spec=httpx.Response)
    resp_ok.status_code = 200
    resp_ok.text = '{"status": "ok", "message": "Promotion code applied successfully"}'
    assert _is_operation_success(resp_ok) is True

    resp_created = MagicMock(spec=httpx.Response)
    resp_created.status_code = 201
    resp_created.text = '{"success": true, "transfer_id": "tx_9981"}'
    assert _is_operation_success(resp_created) is True

    # 2. Error / Exhausted operations
    resp_used = MagicMock(spec=httpx.Response)
    resp_used.status_code = 200
    resp_used.text = '{"status": "error", "message": "Coupon has already used or expired"}'
    assert _is_operation_success(resp_used) is False

    resp_exhausted = MagicMock(spec=httpx.Response)
    resp_exhausted.status_code = 400
    resp_exhausted.text = '{"error": "limit exceeded"}'
    assert _is_operation_success(resp_exhausted) is False

    resp_rate_limited = MagicMock(spec=httpx.Response)
    resp_rate_limited.status_code = 429
    resp_rate_limited.text = "Too many requests"
    assert _is_operation_success(resp_rate_limited) is False


@pytest.mark.asyncio
async def test_audit_race_condition_limit_overrun_detected():
    """Server accepts all 8 concurrent redemption requests, exceeding allowed limit of 1."""
    mock_client = AsyncMock(spec=httpx.AsyncClient)

    def side_effect(*args, **kwargs):
        resp = MagicMock(spec=httpx.Response)
        resp.status_code = 200
        resp.text = (
            '{"status": "success", "message": "Gift card redeemed. Added 50 credits to balance."}'
        )
        return resp

    mock_client.request = AsyncMock(side_effect=side_effect)

    findings = await audit_race_condition(
        client=mock_client,
        target_url="https://target.corp/api/redeem/gift",
        burst_size=8,
        expected_max_success=1,
    )

    assert len(findings) == 1
    f = findings[0]
    assert f.severity == RiskSeverity.HIGH
    assert f.cwe_id == "CWE-362"
    assert "A04:2021-Insecure Design" in str(f.owasp_tag)
    assert "Burst Size: 8 concurrent requests" in str(f.evidence)
    assert "Observed Successful Operations: 8" in str(f.evidence)
    assert "FOR UPDATE" in str(f.remediation)


@pytest.mark.asyncio
async def test_audit_race_condition_properly_enforced_single_success():
    """Server correctly permits only 1 redemption, rejecting concurrent attempts."""
    mock_client = AsyncMock(spec=httpx.AsyncClient)
    call_count = 0

    def side_effect(*args, **kwargs):
        nonlocal call_count
        call_count += 1
        resp = MagicMock(spec=httpx.Response)
        if call_count == 1:
            resp.status_code = 200
            resp.text = '{"status": "success", "message": "Coupon applied"}'
        else:
            resp.status_code = 400
            resp.text = '{"status": "error", "message": "already used"}'
        return resp

    mock_client.request = AsyncMock(side_effect=side_effect)

    findings = await audit_race_condition(
        client=mock_client,
        target_url="https://target.corp/api/coupon/apply",
        burst_size=6,
        expected_max_success=1,
    )

    assert findings == []


@pytest.mark.asyncio
async def test_audit_race_condition_skips_non_sensitive_endpoint():
    """Skips execution when endpoint is not race-sensitive and has no payload."""
    mock_client = AsyncMock(spec=httpx.AsyncClient)

    findings = await audit_race_condition(
        client=mock_client,
        target_url="https://target.corp/about/company-team",
    )

    assert findings == []
    mock_client.request.assert_not_called()


@pytest.mark.asyncio
async def test_audit_race_condition_with_custom_json_data():
    """Triggers burst probe when JSON body payload is provided, regardless of route name."""
    mock_client = AsyncMock(spec=httpx.AsyncClient)

    def side_effect(*args, **kwargs):
        resp = MagicMock(spec=httpx.Response)
        resp.status_code = 200
        resp.text = '{"status": "success", "confirmed": true}'
        return resp

    mock_client.request = AsyncMock(side_effect=side_effect)

    findings = await audit_race_condition(
        client=mock_client,
        target_url="https://target.corp/api/process",
        json_data={"voucher_code": "CYBER2026"},
        burst_size=5,
        expected_max_success=1,
    )

    assert len(findings) == 1
    assert "https://target.corp/api/process" in findings[0].endpoint


def test_race_condition_chain_16_correlation():
    """Validates that a Race Condition finding correlates into Exploit Chain 16."""
    race_finding = WebFinding(
        id="f-race-01",
        title="Race Condition / Concurrency Limit-Overrun (TOCTOU)",
        severity=RiskSeverity.HIGH,
        category="Race Conditions",
        cwe_id="CWE-362",
        endpoint="https://target.corp/api/v1/coupon/redeem",
        description="Limit overrun allows duplicate coupon redemption.",
    )

    chains = VulnerabilityChainingEngine.correlate_findings([race_finding])
    chain_16_list = [
        c
        for c in chains
        if "toctou" in c.chain_id or "Single-Use Voucher Multiplication" in c.title
    ]

    assert len(chain_16_list) == 1
    chain = chain_16_list[0]
    assert chain.combined_cvss == 8.8
    assert chain.severity == RiskSeverity.HIGH
    assert len(chain.chain_steps) == 2
    assert "CWE-362" in chain.chain_steps[0].technique
    assert "Financial Fraud" in chain.chain_steps[1].technique


def test_race_condition_executive_report_dossier():
    """Validates executive report generation with cURL reproduction and locking remediation snippet."""
    f = WebFinding(
        id="f-race-exec",
        title="Race Condition / Concurrency Limit-Overrun (TOCTOU)",
        severity=RiskSeverity.HIGH,
        category="Race Conditions",
        cwe_id="CWE-362",
        endpoint="https://target.corp/api/redeem",
    )

    rep = NetSpecterReport(target="target.corp")
    rep.all_findings = [f]
    html = generate_executive_report(rep)

    assert "Race Condition / Concurrency Limit-Overrun" in html
    assert "CWE-362" in html
    assert "Synchronized Burst Race Condition Demonstration" in html
    assert "with_for_update" in html
    assert "account.coupon_used" in html
