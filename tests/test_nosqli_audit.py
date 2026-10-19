"""
Comprehensive Unit Tests for NetSpecter NoSQL Injection (NoSQLi) Auditor.
Validates error-based detection across MongoDB, CouchDB, DynamoDB,
and Boolean-Blind differential analysis.
"""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest

from netspecter.core.models import RiskSeverity, WebFinding
from netspecter.exploit.chaining import VulnerabilityChainingEngine
from netspecter.reporting.executive import generate_executive_report
from netspecter.web.nosqli_audit import audit_nosqli, detect_nosql_errors


def test_detect_nosql_errors_signatures():
    # 1. MongoDB Mongoose error
    mongo_err = "MongoServerError: unknown operator: $where in query definition"
    res_mongo = detect_nosql_errors(mongo_err)
    assert res_mongo is not None
    assert "MongoDB" in res_mongo[0]

    # 2. CouchDB error
    couch_err = '{"error":"bad_request","reason":"syntax_error, expected valid BSON"}'
    res_couch = detect_nosql_errors(couch_err)
    assert res_couch is not None
    assert "CouchDB" in res_couch[0]

    # 3. DynamoDB error
    dynamo_err = "ValidationException: The provided key element does not match the schema"
    res_dynamo = detect_nosql_errors(dynamo_err)
    assert res_dynamo is not None
    assert "DynamoDB" in res_dynamo[0]

    # 4. Clean body
    clean = '{"status":"success","data":[{"id":1,"name":"Alice"}]}'
    assert detect_nosql_errors(clean) is None


@pytest.mark.asyncio
async def test_audit_nosqli_error_based_detected():
    """Mock server responds with a MongoDB MongoError when bracket operator is injected."""
    mock_client = AsyncMock(spec=httpx.AsyncClient)

    def side_effect(url, **kwargs):
        resp = MagicMock(spec=httpx.Response)
        if "user%5B%24ne%5D=" in url or "user[$ne]=" in url or "%24ne" in url or "$ne" in url:
            resp.status_code = 500
            resp.text = (
                '{"error": "MongoError: CastError: Cast to ObjectId failed for value \'dummy\'"}'
            )
        else:
            resp.status_code = 200
            resp.text = '{"status": "ok", "user": "alice"}'
        return resp

    mock_client.get = AsyncMock(side_effect=side_effect)

    findings = await audit_nosqli(
        client=mock_client,
        target_url="https://target.corp/api/user?user=alice",
    )

    nosqli_findings = [f for f in findings if "nosql injection" in f.title.lower()]
    assert len(nosqli_findings) == 1
    f = nosqli_findings[0]
    assert f.severity == RiskSeverity.HIGH
    assert f.cwe_id == "CWE-943"
    assert f.parameter == "user"
    assert "MongoDB" in (f.evidence or "")


@pytest.mark.asyncio
async def test_audit_nosqli_boolean_blind_detected():
    """Mock server returns 200 with baseline body on $ne (true condition), and 404 on $eq (false condition)."""
    mock_client = AsyncMock(spec=httpx.AsyncClient)

    def side_effect(url, **kwargs):
        resp = MagicMock(spec=httpx.Response)
        if "$ne" in url or "%24ne" in url:
            resp.status_code = 200
            resp.text = '{"items": [{"id": 1, "product": "Laptop"}, {"id": 2, "product": "Phone"}]}'
        elif "$eq" in url or "%24eq" in url:
            resp.status_code = 404
            resp.text = '{"items": []}'
        else:
            # Baseline
            resp.status_code = 200
            resp.text = '{"items": [{"id": 1, "product": "Laptop"}, {"id": 2, "product": "Phone"}]}'
        return resp

    mock_client.get = AsyncMock(side_effect=side_effect)

    findings = await audit_nosqli(
        client=mock_client,
        target_url="https://target.corp/api/search?q=phone",
    )

    blind_findings = [f for f in findings if "boolean-blind" in f.title.lower()]
    assert len(blind_findings) == 1
    f = blind_findings[0]
    assert f.parameter == "q"
    assert "HTTP 404" in (f.evidence or "")


@pytest.mark.asyncio
async def test_audit_nosqli_clean_safe():
    """Target server validates inputs and returns standard responses without error or differential."""
    mock_client = AsyncMock(spec=httpx.AsyncClient)

    def side_effect(url, **kwargs):
        resp = MagicMock(spec=httpx.Response)
        resp.status_code = 200
        resp.text = '{"status": "ok", "count": 1}'
        return resp

    mock_client.get = AsyncMock(side_effect=side_effect)

    findings = await audit_nosqli(
        client=mock_client,
        target_url="https://target.corp/api/profile?id=42",
    )

    assert findings == []


def test_chaining_and_executive_dossier_nosqli():
    """Verifies that NoSQLi correlates into Chain 15 and renders in executive report."""
    f = WebFinding(
        id="f-nosql-test",
        title="NoSQL Injection (Error-Based) in Parameter 'username'",
        severity=RiskSeverity.HIGH,
        category="NoSQL Injection",
        cwe_id="CWE-943",
        endpoint="https://target.corp/api/login",
        parameter="username",
    )

    chains = VulnerabilityChainingEngine.correlate_findings([f])
    assert len(chains) >= 1
    nosql_chain = next(c for c in chains if "nosqli" in c.chain_id.lower())
    assert nosql_chain.severity == RiskSeverity.CRITICAL
    assert "NoSQL Operator Injection" in nosql_chain.title

    # Generate executive report
    from netspecter.core.models import NetSpecterReport

    rep = NetSpecterReport(target="target.corp")
    rep.all_findings = [f]
    rep.vulnerability_chains = chains
    html = generate_executive_report(rep)

    assert "NoSQL Operator Injection" in html
    assert "mongoSanitize" in html
    assert "username[$ne]=dummy" in html
