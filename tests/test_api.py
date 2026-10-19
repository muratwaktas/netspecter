"""
Unit tests for NetSpecter API Security & Contract Auditing Layer (netspecter.api).
Tests OpenAPI 3.0, Swagger 2.0, GraphQL schema parsing, OWASP API Top 10 rules,
live prober verification, and Typer CLI execution.
"""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
from typer.testing import CliRunner

from netspecter.api import (
    ApiLiveProber,
    ApiProtocol,
    ApiSecurityAuditor,
    GraphQLSchemaParser,
    OpenApiParser,
    load_api_spec,
)
from netspecter.cli.main import app
from netspecter.core.models import RiskSeverity

runner = CliRunner()

SAMPLE_OPENAPI_3 = {
    "openapi": "3.0.3",
    "info": {
        "title": "Finance Platform API",
        "version": "1.2.0",
        "description": "Enterprise banking and payment gateway API.",
    },
    "servers": [{"url": "https://api.financecorp.com/v1"}],
    "components": {
        "securitySchemes": {
            "BearerAuth": {
                "type": "http",
                "scheme": "bearer",
                "bearerFormat": "JWT",
            },
            "ApiKeyAuth": {
                "type": "apiKey",
                "name": "X-API-KEY",
                "in": "header",
            },
        }
    },
    "security": [{"BearerAuth": []}],
    "paths": {
        "/users/{userId}": {
            "get": {
                "summary": "Get user profile",
                "operationId": "getUser",
                "parameters": [
                    {
                        "name": "userId",
                        "in": "path",
                        "required": True,
                        "schema": {"type": "integer"},
                    }
                ],
                "responses": {"200": {"description": "User found"}},
            },
            "put": {
                "summary": "Update user profile",
                "requestBody": {
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "name": {"type": "string"},
                                    "email": {"type": "string"},
                                    "role": {"type": "string"},
                                    "is_admin": {"type": "boolean"},
                                },
                            }
                        }
                    }
                },
                "responses": {"200": {"description": "Updated"}},
            },
        },
        "/accounts": {
            "get": {
                "summary": "List all bank accounts",
                "parameters": [
                    {
                        "name": "auth_token",
                        "in": "query",
                        "required": True,
                        "schema": {"type": "string"},
                    }
                ],
                "responses": {"200": {"description": "Account list"}},
            }
        },
        "/webhooks/register": {
            "post": {
                "summary": "Register webhook listener",
                "parameters": [
                    {
                        "name": "webhook_url",
                        "in": "query",
                        "required": True,
                        "schema": {"type": "string"},
                    }
                ],
                "responses": {"201": {"description": "Created"}},
            }
        },
        "/unprotected/transfer": {
            "post": {
                "summary": "Direct wire transfer",
                "security": [],  # Explicitly unauthenticated
                "responses": {"200": {"description": "Wire executed"}},
            }
        },
        "/internal/debug/cache": {
            "get": {
                "summary": "Internal memory cache inspection",
                "deprecated": True,
                "responses": {"200": {"description": "Cache dump"}},
            }
        },
        "/login": {
            "post": {
                "summary": "User authentication",
                "security": [],
                "responses": {"200": {"description": "JWT issued"}},
            }
        },
    },
}

SAMPLE_SWAGGER_2 = {
    "swagger": "2.0",
    "info": {
        "title": "Legacy Gateway API",
        "version": "2.0.0",
    },
    "host": "legacy.api.com",
    "basePath": "/v2",
    "schemes": ["https"],
    "securityDefinitions": {
        "BasicAuth": {
            "type": "basic",
        }
    },
    "paths": {
        "/customers": {
            "get": {
                "summary": "Get all customers",
                "parameters": [
                    {"name": "page", "in": "query", "type": "integer"},
                    {"name": "limit", "in": "query", "type": "integer"},
                ],
                "responses": {"200": {"description": "Success"}},
            }
        }
    },
}

SAMPLE_GRAPHQL_INTROSPECTION = {
    "data": {
        "__schema": {
            "queryType": {"name": "RootQuery"},
            "mutationType": {"name": "RootMutation"},
            "types": [
                {
                    "name": "RootQuery",
                    "fields": [
                        {
                            "name": "getUser",
                            "description": "Fetch user by ID",
                            "args": [{"name": "id", "type": {"name": "ID"}}],
                        },
                        {
                            "name": "searchProducts",
                            "description": "Search product inventory",
                            "args": [{"name": "term", "type": {"name": "String"}}],
                        },
                    ],
                },
                {
                    "name": "RootMutation",
                    "fields": [
                        {
                            "name": "deleteAccount",
                            "description": "Delete user account",
                            "args": [{"name": "accountId", "type": {"name": "ID"}}],
                        }
                    ],
                },
            ],
        }
    }
}


# ==============================================================================
# 1. PARSER TESTS
# ==============================================================================


def test_openapi3_parser_basic() -> None:
    """Test OpenAPI 3.0 parsing of info, servers, security, and endpoints."""
    parser = OpenApiParser(SAMPLE_OPENAPI_3)
    title, version, base_url = parser.parse_info()

    assert title == "Finance Platform API"
    assert version == "1.2.0"
    assert base_url == "https://api.financecorp.com/v1"

    schemes = parser.parse_security_schemes()
    assert len(schemes) == 2
    scheme_names = {s.name for s in schemes}
    assert "BearerAuth" in scheme_names
    assert "ApiKeyAuth" in scheme_names

    endpoints = parser.parse_endpoints()
    assert len(endpoints) >= 6

    # Test path parameter & body schema extraction
    user_put = next(ep for ep in endpoints if ep.path == "/users/{userId}" and ep.method == "PUT")
    assert user_put.authenticated is True
    assert "role" in user_put.request_body_properties
    assert "is_admin" in user_put.request_body_properties

    # Test explicit security: [] overrides global security
    transfer = next(ep for ep in endpoints if ep.path == "/unprotected/transfer")
    assert transfer.authenticated is False

    # Test deprecated endpoint
    debug_ep = next(ep for ep in endpoints if ep.path == "/internal/debug/cache")
    assert debug_ep.is_deprecated is True


def test_swagger2_parser() -> None:
    """Test Swagger 2.0 parsing of host, basePath, security definitions, and pagination."""
    parser = OpenApiParser(SAMPLE_SWAGGER_2)
    title, version, base_url = parser.parse_info()

    assert title == "Legacy Gateway API"
    assert version == "2.0.0"
    assert base_url == "https://legacy.api.com/v2"

    schemes = parser.parse_security_schemes()
    assert len(schemes) == 1
    assert schemes[0].name == "BasicAuth"
    assert schemes[0].scheme_type == "basic"

    endpoints = parser.parse_endpoints()
    assert len(endpoints) == 1
    ep = endpoints[0]
    assert ep.path == "/customers"
    assert ep.method == "GET"
    param_names = {p.name for p in ep.parameters}
    assert "page" in param_names
    assert "limit" in param_names


def test_yaml_openapi_parser() -> None:
    """Test YAML specification format parsing."""
    yaml_content = """
openapi: 3.0.0
info:
  title: YAML API
  version: 0.9.1
paths:
  /ping:
    get:
      summary: Health check
      responses:
        '200':
          description: OK
"""
    parser = OpenApiParser(yaml_content)
    title, version, _ = parser.parse_info()
    assert title == "YAML API"
    assert version == "0.9.1"
    endpoints = parser.parse_endpoints()
    assert len(endpoints) == 1
    assert endpoints[0].path == "/ping"


def test_graphql_introspection_parser() -> None:
    """Test GraphQL introspection conversion to synthetic endpoints."""
    parser = GraphQLSchemaParser(SAMPLE_GRAPHQL_INTROSPECTION)
    endpoints = parser.parse_endpoints()

    assert len(endpoints) == 3
    paths = {ep.path for ep in endpoints}
    assert "/graphql?query=getUser" in paths
    assert "/graphql?query=searchProducts" in paths
    assert "/graphql?mutation=deleteAccount" in paths

    mutation_ep = next(ep for ep in endpoints if "deleteAccount" in ep.path)
    assert mutation_ep.method == "POST"
    assert len(mutation_ep.parameters) == 1
    assert mutation_ep.parameters[0].name == "accountId"


# ==============================================================================
# 2. OWASP API TOP 10 AUDITOR RULES TESTS
# ==============================================================================


def test_api_security_auditor_rules() -> None:
    """Test that ApiSecurityAuditor detects all major OWASP API 2023 risks."""
    parser = OpenApiParser(SAMPLE_OPENAPI_3)
    title, version, base_url = parser.parse_info()
    schemes = parser.parse_security_schemes()
    endpoints = parser.parse_endpoints()

    auditor = ApiSecurityAuditor(
        endpoints=endpoints,
        security_schemes=schemes,
        spec_source="finance_spec.json",
        api_title=title,
        api_version=version,
        base_url=base_url,
        protocol=ApiProtocol.REST_OPENAPI,
    )
    report = auditor.audit()

    assert report.total_endpoints == len(endpoints)
    assert len(report.findings) > 0

    finding_tags = {f.owasp_tag for f in report.findings if f.owasp_tag}

    # 1. API1:2023 - BOLA candidate on /users/{userId}
    assert any("API1:2023" in tag for tag in finding_tags)
    bola = next(f for f in report.findings if "API1:2023" in (f.owasp_tag or ""))
    assert bola.evidence is not None and "userId" in bola.evidence

    # 2. API2:2023 - Broken Authentication on /unprotected/transfer
    assert any("API2:2023" in tag for tag in finding_tags)
    auth_finding = next(
        f
        for f in report.findings
        if f.endpoint == "/unprotected/transfer" and "API2:2023" in (f.owasp_tag or "")
    )
    assert auth_finding.severity == RiskSeverity.HIGH

    # /login should NOT trigger Broken Authentication because it's in PUBLIC_PATH_ALLOWLIST
    login_auth = [
        f for f in report.findings if f.endpoint == "/login" and "API2:2023" in (f.owasp_tag or "")
    ]
    assert len(login_auth) == 0

    # 3. API3:2023 - Mass Assignment (BOPLA) on /users/{userId} PUT
    assert any("API3:2023" in tag for tag in finding_tags)
    mass_assign = next(f for f in report.findings if "API3:2023" in (f.owasp_tag or ""))
    assert mass_assign.evidence is not None and (
        "role" in mass_assign.evidence or "is_admin" in mass_assign.evidence
    )

    # 4. API4:2023 - Missing pagination on collection /accounts
    assert any("API4:2023" in tag for tag in finding_tags)
    pagination = next(
        f
        for f in report.findings
        if f.endpoint == "/accounts" and "API4:2023" in (f.owasp_tag or "")
    )
    assert pagination.severity == RiskSeverity.MEDIUM

    # 5. API7:2023 - SSRF vector on /webhooks/register
    assert any("API7:2023" in tag for tag in finding_tags)
    ssrf = next(f for f in report.findings if "API7:2023" in (f.owasp_tag or ""))
    assert ssrf.evidence is not None and "webhook_url" in ssrf.evidence

    # 6. API8:2023 - Sensitive query parameter (auth_token in URL query)
    assert any("API8:2023" in tag for tag in finding_tags)
    token_query = next(f for f in report.findings if f.evidence and "auth_token" in f.evidence)
    assert token_query.severity == RiskSeverity.MEDIUM

    # 7. API9:2023 - Deprecated and Internal endpoint
    assert any("API9:2023" in tag for tag in finding_tags)
    internal = next(f for f in report.findings if "/internal/debug/cache" in f.endpoint)
    assert internal.severity in (RiskSeverity.LOW, RiskSeverity.MEDIUM)


# ==============================================================================
# 3. LIVE PROBER TESTS
# ==============================================================================


@pytest.mark.asyncio
async def test_api_live_prober_unauthenticated_leak() -> None:
    """Test ApiLiveProber detecting live unauthenticated data exposure via MockTransport."""

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path in ("/users/1", "/v1/users/1"):
            return httpx.Response(
                200,
                headers={"Content-Type": "application/json"},
                json={
                    "id": 1,
                    "username": "admin",
                    "email": "admin@financecorp.com",
                    "balance": 99999,
                },
            )
        return httpx.Response(404)

    mock_transport = httpx.MockTransport(handler)

    parser = OpenApiParser(SAMPLE_OPENAPI_3)
    endpoints = parser.parse_endpoints()

    # Create unauthenticated endpoint for testing
    user_ep = next(ep for ep in endpoints if ep.path == "/users/{userId}" and ep.method == "GET")
    user_ep.authenticated = False  # Set to unauthenticated

    prober = ApiLiveProber(
        base_url="https://api.financecorp.com",
        endpoints=[user_ep],
        transport=mock_transport,
    )
    findings = await prober.probe()

    assert len(findings) == 1
    finding = findings[0]
    assert "Live Unauthenticated API Endpoint" in finding.title
    assert finding.evidence is not None and "admin@financecorp.com" in finding.evidence
    assert finding.cwe_id == "CWE-306"


@pytest.mark.asyncio
async def test_api_live_prober_stack_trace_leak() -> None:
    """Test ApiLiveProber detecting internal stack trace exposure on HTTP 500 error."""

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            500,
            text="Internal Server Error\nTraceback (most recent call last):\n  File 'app.py', line 42 in get_data\nZeroDivisionError",
        )

    mock_transport = httpx.MockTransport(handler)

    parser = OpenApiParser(SAMPLE_OPENAPI_3)
    endpoints = parser.parse_endpoints()
    user_ep = endpoints[0]

    prober = ApiLiveProber(
        base_url="https://api.financecorp.com",
        endpoints=[user_ep],
        transport=mock_transport,
    )
    findings = await prober.probe()

    assert len(findings) == 1
    assert "Leaking Internal Stack Trace" in findings[0].title
    assert findings[0].cwe_id == "CWE-209"


# ==============================================================================
# 4. SPEC LOADER TESTS
# ==============================================================================


@pytest.mark.asyncio
async def test_load_api_spec_local_file(tmp_path: Path) -> None:
    """Test load_api_spec loading from a local file path."""
    spec_file = tmp_path / "test_openapi.json"
    spec_file.write_text(json.dumps(SAMPLE_OPENAPI_3), encoding="utf-8")

    content, source, base = await load_api_spec(str(spec_file))
    assert "Finance Platform API" in content
    assert source == str(spec_file.resolve())
    assert base is None


# ==============================================================================
# 5. CLI EXECUTION TESTS
# ==============================================================================


def test_cli_api_help() -> None:
    """Test CLI api help subcommand."""
    result = runner.invoke(app, ["api", "--help"])
    assert result.exit_code == 0
    assert "audit" in result.stdout


def test_cli_api_audit_local_file(tmp_path: Path) -> None:
    """Test running netspecter api audit command on local OpenAPI file."""
    spec_file = tmp_path / "openapi_test.json"
    spec_file.write_text(json.dumps(SAMPLE_OPENAPI_3), encoding="utf-8")

    out_json = tmp_path / "api_report.json"

    result = runner.invoke(
        app,
        [
            "api",
            "audit",
            str(spec_file),
            "--no-live",
            "--json",
            str(out_json),
        ],
    )
    assert result.exit_code == 0
    assert "Finance Platform API" in result.stdout
    assert "OWASP API Security Audit" in result.stdout
    assert out_json.exists()

    data = json.loads(out_json.read_text(encoding="utf-8"))
    assert data["target"] == str(spec_file)
    assert len(data["all_findings"]) > 0
