"""
Unit tests for NetSpecter Dashboard Security Standards & Crypto API Routes.
Tests /api/standards/rules, /api/standards/evaluate, /api/standards/jwt/audit,
and /api/standards/ssrf/validate.
"""

from __future__ import annotations

import base64
import json

import pytest
from fastapi.testclient import TestClient

from netspecter.dashboard.app import create_app


@pytest.fixture
def client() -> TestClient:
    app = create_app()
    return TestClient(app)


def test_get_standards_rules_endpoint(client: TestClient) -> None:
    resp = client.get("/api/standards/rules")
    assert resp.status_code == 200
    data = resp.json()
    assert data["total"] >= 7
    rule_ids = [r["id"] for r in data["rules"]]
    assert "SEC-STD-RBAC-01" in rule_ids
    assert "SEC-STD-AUTH-01" in rule_ids
    assert "SEC-STD-RATE-01" in rule_ids


def test_evaluate_compliance_endpoint(client: TestClient) -> None:
    payload = {
        "target_url": "https://testapp.local",
        "findings": [
            {
                "category": "Broken Access Control",
                "title": "CORS Misconfiguration: Insecure Origin",
                "severity": "HIGH",
                "endpoint": "https://testapp.local/api",
            }
        ],
    }
    resp = client.post("/api/standards/evaluate", json=payload)
    assert resp.status_code == 200
    data = resp.json()
    assert data["target"] == "https://testapp.local"
    assert data["compliance_score_percent"] < 100.0
    assert "SEC-STD-RBAC-01" in data["failed_rules"]
    assert len(data["gap_findings"]) >= 1


def test_jwt_audit_endpoint(client: TestClient) -> None:
    # Craft 'none' algorithm token
    h = (
        base64.urlsafe_b64encode(json.dumps({"alg": "none", "typ": "JWT"}).encode())
        .rstrip(b"=")
        .decode()
    )
    p = base64.urlsafe_b64encode(json.dumps({"sub": "admin"}).encode()).rstrip(b"=").decode()
    token = f"{h}.{p}."

    resp = client.post("/api/standards/jwt/audit", json={"token": token})
    assert resp.status_code == 200
    data = resp.json()
    assert data["header"]["alg"] == "none"
    assert data["payload"]["sub"] == "admin"
    assert data["findings_count"] >= 1
    titles = [f["title"] for f in data["findings"]]
    assert any("none" in t.lower() for t in titles)


def test_ssrf_validate_endpoint(client: TestClient) -> None:
    # 1. Cloud Metadata Check
    resp = client.post(
        "/api/standards/ssrf/validate",
        json={"url": "http://169.254.169.254/latest/meta-data/"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["is_safe"] is False
    assert data["severity"] == "CRITICAL"

    # 2. Legitimate URL Check
    resp_safe = client.post(
        "/api/standards/ssrf/validate",
        json={"url": "https://example.com/api/v1"},
    )
    assert resp_safe.status_code == 200
    data_safe = resp_safe.json()
    assert data_safe["is_safe"] is True
    assert data_safe["severity"] is None


def test_redirect_validate_endpoint(client: TestClient) -> None:
    # 1. Dangerous scheme
    resp_bad = client.post(
        "/api/standards/redirect/validate",
        json={"url": "javascript:alert(1)"},
    )
    assert resp_bad.status_code == 200
    assert resp_bad.json()["is_safe"] is False

    # 2. Protocol relative
    resp_proto = client.post(
        "/api/standards/redirect/validate",
        json={"url": "//attacker.com"},
    )
    assert resp_proto.status_code == 200
    assert resp_proto.json()["is_safe"] is False

    # 3. Safe relative redirect
    resp_rel = client.post(
        "/api/standards/redirect/validate",
        json={"url": "/dashboard/overview"},
    )
    assert resp_rel.status_code == 200
    assert resp_rel.json()["is_safe"] is True

    # 4. Whitelist check
    resp_wl = client.post(
        "/api/standards/redirect/validate",
        json={"url": "https://allowed.com/auth", "allowed_hosts": ["allowed.com"]},
    )
    assert resp_wl.status_code == 200
    assert resp_wl.json()["is_safe"] is True


def test_json_audit_endpoint(client: TestClient) -> None:
    payload = {
        "user": "test",
        "__proto__": {
            "isAdmin": True,
        },
        "nested": [
            {"constructor": {"prototype": {"polluted": True}}},
        ],
    }
    resp = client.post(
        "/api/standards/json/audit",
        json={"data": payload, "sanitize": True},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["issues_count"] >= 2
    assert "__proto__" not in data["sanitized"]
    assert "user" in data["sanitized"]
