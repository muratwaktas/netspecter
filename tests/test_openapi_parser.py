"""
Tests for NetSpecter OpenAPI / Swagger Specification Ingestion Engine.
Validates OpenAPI 3.0/3.1 and Swagger 2.0 parsing, path variable substitution,
query & body injection target extraction, and FuzzEngine integration.
"""

from __future__ import annotations

import json
from typing import Any

from netspecter.crawler.openapi_parser import OpenApiParser
from netspecter.fuzzer.engine import AsyncFuzzEngine

SAMPLE_OPENAPI_V3: dict[str, Any] = {
    "openapi": "3.0.0",
    "info": {"title": "Acme Core Banking API", "version": "1.0.0"},
    "paths": {
        "/api/v1/users/{user_id}": {
            "get": {
                "summary": "Retrieve user profile by ID",
                "operationId": "getUserById",
                "parameters": [
                    {
                        "name": "user_id",
                        "in": "path",
                        "required": True,
                        "schema": {"type": "integer"},
                    },
                    {
                        "name": "include_details",
                        "in": "query",
                        "required": False,
                        "schema": {"type": "boolean"},
                    },
                ],
                "responses": {"200": {"description": "User details"}},
            },
            "delete": {
                "summary": "Delete account",
                "parameters": [
                    {"name": "user_id", "in": "path", "required": True},
                ],
                "responses": {"204": {"description": "Deleted"}},
            },
        },
        "/api/v1/auth/login": {
            "post": {
                "summary": "Authenticate user credentials",
                "operationId": "authLogin",
                "requestBody": {
                    "required": True,
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "username": {"type": "string"},
                                    "password": {"type": "string"},
                                    "mfa_token": {"type": "string"},
                                },
                            }
                        }
                    },
                },
                "responses": {"200": {"description": "JWT Auth Token"}},
            }
        },
    },
}

SAMPLE_SWAGGER_V2: dict[str, Any] = {
    "swagger": "2.0",
    "info": {"title": "Legacy Enterprise Services", "version": "2.0"},
    "basePath": "/v2",
    "paths": {
        "/items/search": {
            "get": {
                "summary": "Search catalog items",
                "parameters": [
                    {"name": "query", "in": "query", "type": "string"},
                    {"name": "category", "in": "query", "type": "string"},
                ],
                "responses": {"200": {"description": "Search results"}},
            }
        }
    },
}


def test_openapi_parser_validity() -> None:
    parser = OpenApiParser("https://api.corp.local", SAMPLE_OPENAPI_V3)
    assert parser.is_valid_spec() is True

    swagger_parser = OpenApiParser("https://api.corp.local", SAMPLE_SWAGGER_V2)
    assert swagger_parser.is_valid_spec() is True

    invalid_parser = OpenApiParser("https://api.corp.local", {"data": 123})
    assert invalid_parser.is_valid_spec() is False


def test_openapi_v3_endpoint_extraction() -> None:
    parser = OpenApiParser("https://api.corp.local", SAMPLE_OPENAPI_V3)
    endpoints = parser.extract_endpoints()

    assert len(endpoints) == 3
    get_user = next(e for e in endpoints if e.method == "GET")
    assert "/api/v1/users/1" in get_user.url
    assert "include_details=" in get_user.url
    assert "user_id" in get_user.parameters
    assert "include_details" in get_user.parameters

    delete_user = next(e for e in endpoints if e.method == "DELETE")
    assert "/api/v1/users/1" in delete_user.url

    post_login = next(e for e in endpoints if e.method == "POST")
    assert post_login.url == "https://api.corp.local/api/v1/auth/login"
    assert "username" in post_login.parameters
    assert "password" in post_login.parameters


def test_openapi_v3_injection_targets_extraction() -> None:
    parser = OpenApiParser("https://api.corp.local", json.dumps(SAMPLE_OPENAPI_V3))
    targets = parser.extract_injection_targets()

    # Should find query/path param targets and POST json body targets
    param_names = [t.param_name for t in targets]
    assert "include_details" in param_names
    assert "username" in param_names
    assert "password" in param_names
    assert "mfa_token" in param_names

    login_user_target = next(t for t in targets if t.param_name == "username")
    assert login_user_target.method == "POST"
    assert login_user_target.is_form is True
    assert "username" in login_user_target.form_inputs


def test_swagger_v2_extraction() -> None:
    parser = OpenApiParser("https://legacy.corp.local", SAMPLE_SWAGGER_V2)
    endpoints = parser.extract_endpoints()
    assert len(endpoints) == 1
    assert "query=" in endpoints[0].url

    targets = parser.extract_injection_targets()
    target_params = {t.param_name for t in targets}
    assert "query" in target_params
    assert "category" in target_params


def test_fuzzer_engine_openapi_integration() -> None:
    fuzzer = AsyncFuzzEngine(
        target_url="https://api.corp.local",
        openapi_spec=SAMPLE_OPENAPI_V3,
    )
    targets = fuzzer.extract_injection_targets()

    # Targets extracted directly from OpenAPI specification
    target_names = {t.param_name for t in targets}
    assert "username" in target_names
    assert "password" in target_names
    assert "include_details" in target_names


def test_openapi_security_schemes_extraction() -> None:
    spec_with_auth = dict(SAMPLE_OPENAPI_V3)
    spec_with_auth["components"] = {
        "securitySchemes": {
            "bearerAuth": {
                "type": "http",
                "scheme": "bearer",
                "bearerFormat": "JWT",
            },
            "apiKeyAuth": {
                "type": "apiKey",
                "in": "header",
                "name": "X-API-KEY",
            },
        }
    }

    parser = OpenApiParser("https://api.corp.local", spec_with_auth)
    schemes = parser.extract_security_schemes()
    assert "bearerAuth" in schemes
    assert schemes["bearerAuth"]["scheme"] == "bearer"
    assert "apiKeyAuth" in schemes
    assert schemes["apiKeyAuth"]["name"] == "X-API-KEY"

