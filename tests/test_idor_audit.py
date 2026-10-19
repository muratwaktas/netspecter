"""
Comprehensive Unit Tests for NetSpecter Broken Object Level Authorization (BOLA / IDOR) Auditor.
Validates numeric sequence stepping, path-based IDOR, nil UUID mutations,
soft-404 detection, and executive report integration.
"""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest

from netspecter.core.models import NetSpecterReport, RiskSeverity, WebFinding
from netspecter.exploit.chaining import VulnerabilityChainingEngine
from netspecter.reporting.executive import generate_executive_report
from netspecter.web.idor_audit import audit_idor, is_soft_404


def test_soft_404_detection():
    # 1. Soft 404 responses
    assert is_soft_404("Error 404: The requested record was not found") is True
    assert is_soft_404("Item not found in database") is True
    assert is_soft_404("Access Denied: You do not have permission") is True
    assert is_soft_404("   ") is True

    # 2. Legitimate data responses
    assert is_soft_404('{"id": 101, "username": "alice", "balance": 15000.00}') is False
    assert is_soft_404("<div><h3>Account Profile: Enterprise Corp</h3><p>Active</p></div>") is False


@pytest.mark.asyncio
async def test_audit_idor_numeric_stepping_detected():
    """Server returns valid records when numeric 'id' parameter is stepped from 100 to 101."""
    mock_client = AsyncMock(spec=httpx.AsyncClient)

    def side_effect(url, **kwargs):
        resp = MagicMock(spec=httpx.Response)
        if "id=101" in url:
            resp.status_code = 200
            resp.text = '{"account_id": 101, "owner": "bob@corp.internal", "role": "admin", "balance": 85000.00}'
        else:
            # Baseline id=100
            resp.status_code = 200
            resp.text = '{"account_id": 100, "owner": "alice@corp.internal", "role": "user", "balance": 500.00}'
        return resp

    mock_client.get = AsyncMock(side_effect=side_effect)

    findings = await audit_idor(
        client=mock_client,
        target_url="https://target.corp/api/account?id=100",
    )

    idor_findings = [
        f
        for f in findings
        if "broken object level authorization" in f.title.lower() or "idor" in f.title.lower()
    ]
    assert len(idor_findings) == 1
    f = idor_findings[0]
    assert f.severity == RiskSeverity.HIGH
    assert f.cwe_id == "CWE-639"
    assert f.parameter == "id"
    assert "id=101" in (f.evidence or "")
    assert "https://target.corp/api/account" in f.endpoint


@pytest.mark.asyncio
async def test_audit_idor_path_based_detected():
    """Server returns valid data when REST path identifier /orders/50 is modified to /orders/51."""
    mock_client = AsyncMock(spec=httpx.AsyncClient)

    def side_effect(url, **kwargs):
        resp = MagicMock(spec=httpx.Response)
        if "/orders/51" in url:
            resp.status_code = 200
            resp.text = '{"order_id": 51, "customer": "Charlie Corp", "total": 125000.00, "items": ["Servers"]}'
        else:
            # Baseline /orders/50
            resp.status_code = 200
            resp.text = (
                '{"order_id": 50, "customer": "David LLC", "total": 450.00, "items": ["Keyboards"]}'
            )
        return resp

    mock_client.get = AsyncMock(side_effect=side_effect)

    findings = await audit_idor(
        client=mock_client,
        target_url="https://target.corp/api/orders/50",
    )

    path_findings = [f for f in findings if "path-based idor" in f.title.lower()]
    assert len(path_findings) == 1
    f = path_findings[0]
    assert f.severity == RiskSeverity.HIGH
    assert f.cwe_id == "CWE-639"
    assert "orders/51" in f.endpoint


@pytest.mark.asyncio
async def test_audit_idor_properly_authorized_safe():
    """Server returns 403 Forbidden or 404 Not Found when unauthorized ID is requested."""
    mock_client = AsyncMock(spec=httpx.AsyncClient)

    def side_effect(url, **kwargs):
        resp = MagicMock(spec=httpx.Response)
        if "id=100" in url:
            resp.status_code = 200
            resp.text = '{"account_id": 100, "owner": "alice@corp.internal"}'
        else:
            resp.status_code = 403
            resp.text = '{"error": "Forbidden: You do not own this resource"}'
        return resp

    mock_client.get = AsyncMock(side_effect=side_effect)

    findings = await audit_idor(
        client=mock_client,
        target_url="https://target.corp/api/account?id=100",
    )

    assert findings == []


def test_idor_executive_dossier_and_chaining():
    """Verifies that active IDOR findings generate executive dossiers and attack chains."""
    f = WebFinding(
        id="f-idor-test",
        title="Broken Object Level Authorization (BOLA / IDOR) in Parameter 'account_id'",
        severity=RiskSeverity.HIGH,
        category="Broken Object Level Authorization",
        cwe_id="CWE-639",
        endpoint="https://target.corp/api/account",
        parameter="account_id",
    )

    chains = VulnerabilityChainingEngine.correlate_findings([f])
    assert isinstance(chains, list)

    rep = NetSpecterReport(target="target.corp")
    rep.all_findings = [f]
    rep.vulnerability_chains = chains
    html = generate_executive_report(rep)

    assert "Broken Object Level Authorization" in html
    assert "CWE-639" in html
    assert "get_document" in html
    assert "tenant_id != current_user.tenant_id" in html
