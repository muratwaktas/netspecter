"""
NetSpecter APISpecter: Stateful OWASP API Security Top 10 (2023) Test Suite.
Validates differential BOLA fuzzing, BFLA administrative escalation,
business logic race conditions, GraphQL AST query bombs, shadow API inventory drift,
CLI commands, and Dashboard REST API endpoints.
"""

from __future__ import annotations

import httpx
import pytest
from starlette.testclient import TestClient
from typer.testing import CliRunner

from netspecter.api.apispecter_engine import ApiSpecterEngine
from netspecter.api.bfla_engine import BflaAuditEngine
from netspecter.api.bola_engine import BolaAuditEngine
from netspecter.api.business_logic_fuzzer import BusinessLogicFuzzer
from netspecter.api.graphql_lab import GraphQLLab
from netspecter.api.models import ApiEndpoint, ApiParameter
from netspecter.api.shadow_zombie_detector import ShadowZombieDetector
from netspecter.api.stateful_models import (
    ApiAuthContext,
    ApiRole,
    ApiRoleMatrix,
    BflaFinding,
    BolaFinding,
    BusinessLogicFinding,
    GraphQLFinding,
    ShadowApiFinding,
)
from netspecter.cli.commands.api import app as api_cli_app
from netspecter.core.models import NetSpecterReport, RiskSeverity
from netspecter.dashboard.app import create_app

runner = CliRunner()


@pytest.fixture
def test_client() -> TestClient:
    app = create_app()
    return TestClient(app)


def test_api_stateful_models_and_role_matrix() -> None:
    """Test ApiRoleMatrix default generation and model conversion to WebFindings."""
    matrix = ApiRoleMatrix.create_default()
    assert "user_a" in matrix.contexts
    assert "user_b" in matrix.contexts
    assert "admin" in matrix.contexts
    assert "anonymous" in matrix.contexts

    user_a = matrix.contexts["user_a"]
    headers = user_a.get_headers()
    assert "Authorization" in headers
    assert "Bearer" in headers["Authorization"]

    # Test BolaFinding to WebFinding
    bola = BolaFinding(
        endpoint="/api/v1/accounts/{id}",
        method="GET",
        owner_identity="User A",
        violating_identity="User B",
        target_resource_id="ACC-1001",
        status_code=200,
        data_leaked_snippet='{"balance": 1000}',
    )
    wf_bola = bola.to_web_finding()
    assert "BOLA" in wf_bola.category
    assert wf_bola.severity == RiskSeverity.CRITICAL

    # Test BflaFinding to WebFinding
    bfla = BflaFinding(
        endpoint="/api/v1/admin/users",
        method="DELETE",
        required_role=ApiRole.ADMIN,
        tested_role=ApiRole.USER_A,
        status_code=200,
    )
    wf_bfla = bfla.to_web_finding()
    assert "BFLA" in wf_bfla.category

    # Test BusinessLogicFinding
    logic = BusinessLogicFinding(
        endpoint="/api/checkout/coupon",
        attack_vector="CONCURRENT_RACE_CONDITION",
        concurrent_requests=10,
        successful_executions=4,
        details="Coupon redeemed 4 times",
        evidence="HTTP 200",
        remediation="Enforce locks",
    )
    wf_logic = logic.to_web_finding()
    assert wf_logic.cwe_id == "CWE-362"

    # Test GraphQLFinding
    gql = GraphQLFinding(
        endpoint="/graphql",
        query_type="CIRCULAR_NESTING_DEPTH_BOMB",
        depth_or_count=15,
        details="Deep nesting allowed",
        evidence="HTTP 200",
        remediation="Add depth limit",
    )
    wf_gql = gql.to_web_finding()
    assert "GRAPHQL" in wf_gql.title

    # Test ShadowApiFinding
    shadow = ShadowApiFinding(
        endpoint="/api/v1/internal",
        is_zombie=True,
        status_code=200,
    )
    wf_shadow = shadow.to_web_finding()
    assert "ZOMBIE" in wf_shadow.title


def test_bola_engine_identification_and_simulation() -> None:
    """Test BOLA candidate identification and simulated testing."""
    engine = BolaAuditEngine()

    ep_with_path_param = ApiEndpoint(path="/api/v1/users/{userId}/profile", method="GET")
    ep_with_declared_param = ApiEndpoint(
        path="/api/v1/orders",
        method="GET",
        parameters=[ApiParameter(name="order_id", in_location="query")],
    )
    ep_static = ApiEndpoint(path="/api/v1/health", method="GET")

    candidates = engine.identify_bola_candidate_endpoints(
        [ep_with_path_param, ep_with_declared_param, ep_static]
    )
    assert len(candidates) == 2
    assert ep_static not in candidates

    # Test simulated contract audit
    findings = engine.audit_simulated_contract(ep_with_path_param, simulated_response_status=200)
    assert len(findings) == 1
    assert findings[0].status_code == 200
    assert findings[0].target_resource_id == "usr-1001"


@pytest.mark.asyncio
async def test_bola_engine_live_probing_mock() -> None:
    """Test BOLA differential live probe with httpx mock transport."""
    engine = BolaAuditEngine()
    ep = ApiEndpoint(path="/api/v1/documents/{docId}", method="GET")

    # Mock handler that returns 200 OK with sensitive doc content
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"docId": "doc-999", "confidential": "secret patent data"})

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        findings = await engine.audit_endpoint_live(
            base_url="https://mock.api",
            endpoint=ep,
            client=client,
        )
        assert len(findings) == 1
        assert findings[0].status_code == 200
        assert "secret patent data" in findings[0].data_leaked_snippet


def test_bfla_engine_identification_and_simulation() -> None:
    """Test BFLA administrative endpoint identification and simulated audit."""
    engine = BflaAuditEngine()

    ep_admin = ApiEndpoint(path="/api/v1/admin/tenants", method="GET")
    ep_manage = ApiEndpoint(path="/api/v1/manage/settings", method="POST")
    ep_user_delete = ApiEndpoint(path="/api/v1/users/{id}", method="DELETE")
    ep_public = ApiEndpoint(path="/api/v1/products", method="GET")

    admin_eps = engine.identify_administrative_endpoints(
        [ep_admin, ep_manage, ep_user_delete, ep_public]
    )
    assert len(admin_eps) == 3
    assert ep_public not in admin_eps

    # Simulated audit
    findings = engine.audit_simulated_contract(ep_admin, simulated_response_status=200)
    assert len(findings) == 1
    assert findings[0].required_role == ApiRole.ADMIN
    assert findings[0].status_code == 200


@pytest.mark.asyncio
async def test_bfla_engine_live_probing_mock() -> None:
    """Test BFLA live probe with low-privilege user token returning 200 OK."""
    engine = BflaAuditEngine()
    ep = ApiEndpoint(path="/api/admin/system/reboot", method="POST")

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"status": "rebooting"})

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        findings = await engine.audit_endpoint_live(
            base_url="https://mock.api",
            endpoint=ep,
            client=client,
        )
        assert len(findings) >= 1
        assert findings[0].status_code == 200
        assert findings[0].severity == RiskSeverity.CRITICAL


@pytest.mark.asyncio
async def test_business_logic_concurrency_race() -> None:
    """Test concurrency race condition detection."""
    fuzzer = BusinessLogicFuzzer()
    ep = ApiEndpoint(path="/api/v1/vouchers/redeem", method="POST")
    auth_ctx = ApiAuthContext(name="Shopper", token="token123")

    # Mock handler that allows 3 simultaneous requests
    call_count = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal call_count
        call_count += 1
        if call_count <= 3:
            return httpx.Response(200, json={"discount_applied": True})
        return httpx.Response(400, json={"error": "Voucher already used"})

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        findings = await fuzzer.audit_concurrency_race(
            base_url="https://mock.api",
            endpoint=ep,
            client=client,
            auth_ctx=auth_ctx,
            concurrency=5,
        )
        assert len(findings) == 1
        assert findings[0].successful_executions == 3
        assert findings[0].attack_vector == "CONCURRENT_RACE_CONDITION"


def test_graphql_lab_depth_and_batch_synthesis() -> None:
    """Test GraphQL AST query depth and alias batching generator."""
    lab = GraphQLLab()
    bomb = lab.generate_depth_bomb(depth=10, root_field="viewer", nested_field="friends")
    assert "query DepthBomb" in bomb
    assert "friends" in bomb

    batch = lab.generate_alias_batch_bomb(count=20)
    assert "q0:" in batch
    assert "q19:" in batch

    sim_findings = lab.simulate_graphql_audit("/api/graphql")
    assert len(sim_findings) == 2
    assert any("DEPTH_BOMB" in f.query_type for f in sim_findings)


def test_shadow_zombie_detector() -> None:
    """Test shadow API drift and zombie API identification."""
    detector = ShadowZombieDetector()

    doc_eps = [ApiEndpoint(path="/api/v2/users", method="GET")]
    observed = ["/api/v2/users", "/api/v2/hidden_export", "/internal/metrics"]

    shadow_findings = detector.detect_specification_drift(doc_eps, observed)
    assert len(shadow_findings) == 2
    assert any(f.endpoint == "/api/v2/hidden_export" for f in shadow_findings)

    sim_findings = detector.simulate_shadow_detection()
    assert len(sim_findings) == 2


def test_apispecter_engine_and_report_integration() -> None:
    """Test master ApiSpecterEngine and NetSpecterReport integration."""
    engine = ApiSpecterEngine()
    report = engine.simulate_enterprise_api_audit("https://fintech.corp")

    assert report.total_findings_count > 0
    assert len(report.bola_findings) >= 1
    assert len(report.bfla_findings) >= 1
    assert len(report.graphql_findings) >= 1

    web_findings = report.to_web_findings()
    assert len(web_findings) == report.total_findings_count

    # Test NetSpecterReport integration
    unified = NetSpecterReport(
        target="https://fintech.corp",
        scan_type="api",
        api_specter_report=report,
    )
    unified.calculate_summary()
    assert len(unified.all_findings) >= len(web_findings)
    assert unified.summary.critical_findings > 0


def test_api_cli_commands() -> None:
    """Test CLI commands: bola, bfla, graphql, specter."""
    # 1. BOLA command
    res1 = runner.invoke(api_cli_app, ["bola", "--target", "https://api.test.corp"])
    assert res1.exit_code == 0
    assert "BOLA / IDOR" in res1.stdout

    # 2. BFLA command
    res2 = runner.invoke(api_cli_app, ["bfla", "--target", "https://api.test.corp"])
    assert res2.exit_code == 0
    assert "BFLA" in res2.stdout

    # 3. GraphQL command
    res3 = runner.invoke(api_cli_app, ["graphql", "--target", "https://api.test.corp/graphql"])
    assert res3.exit_code == 0
    assert "GRAPHQL" in res3.stdout

    # 4. Specter full command
    res4 = runner.invoke(api_cli_app, ["specter", "--target", "https://api.test.corp"])
    assert res4.exit_code == 0
    assert "APISPECTER" in res4.stdout


def test_dashboard_apispecter_rest_api(test_client: TestClient) -> None:
    """Test FastAPI dashboard APISpecter REST endpoints."""
    # 1. /api/apispecter/demo
    resp_demo = test_client.get("/api/apispecter/demo")
    assert resp_demo.status_code == 200
    data = resp_demo.json()
    assert "bola_findings" in data
    assert "bfla_findings" in data
    assert "graphql_findings" in data

    # 2. /api/apispecter/audit
    resp_audit = test_client.post(
        "/api/apispecter/audit", json={"base_url": "https://api.fintech.corp"}
    )
    assert resp_audit.status_code == 200
    assert resp_audit.json()["total_endpoints_evaluated"] > 0

    # 3. /api/apispecter/bola
    resp_bola = test_client.post(
        "/api/apispecter/bola", json={"base_url": "https://api.fintech.corp"}
    )
    assert resp_bola.status_code == 200
    assert resp_bola.json()["total_findings"] > 0

    # 4. /api/apispecter/bfla
    resp_bfla = test_client.post(
        "/api/apispecter/bfla", json={"base_url": "https://api.fintech.corp"}
    )
    assert resp_bfla.status_code == 200
    assert resp_bfla.json()["total_findings"] > 0

    # 5. /api/apispecter/graphql
    resp_gql = test_client.post(
        "/api/apispecter/graphql", json={"base_url": "https://api.fintech.corp"}
    )
    assert resp_gql.status_code == 200
    assert resp_gql.json()["total_findings"] > 0
