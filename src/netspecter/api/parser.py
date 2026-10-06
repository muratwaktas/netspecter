"""
NetSpecter API Specification Parsers.
Parses OpenAPI 3.x, Swagger 2.0 (JSON and YAML), and GraphQL schema introspection
payloads into unified, strongly-typed internal data representations.
"""

from __future__ import annotations

import json
import logging
from typing import Any

import yaml

from netspecter.api.models import (
    ApiEndpoint,
    ApiParameter,
    ApiSecurityScheme,
)

logger = logging.getLogger("netspecter.api.parser")


class OpenApiParser:
    """Parses OpenAPI 3.x and Swagger 2.0 specifications."""

    def __init__(self, raw_content: str | dict[str, Any]) -> None:
        if isinstance(raw_content, str):
            try:
                self.spec: dict[str, Any] = json.loads(raw_content)
            except json.JSONDecodeError:
                self.spec = yaml.safe_load(raw_content) or {}
        else:
            self.spec = raw_content or {}

        if not isinstance(self.spec, dict):
            self.spec = {}

        self.is_openapi3 = "openapi" in self.spec
        self.is_swagger2 = self.spec.get("swagger", "").startswith("2.")

    def parse_info(self) -> tuple[str, str, str | None]:
        """Extract API title, version, and base URL."""
        info = self.spec.get("info", {})
        title = info.get("title", "Untitled API Specification")
        version = info.get("version", "1.0.0")

        base_url = None
        if self.is_openapi3:
            servers = self.spec.get("servers", [])
            if servers and isinstance(servers[0], dict):
                base_url = servers[0].get("url")
        elif self.is_swagger2:
            host = self.spec.get("host")
            base_path = self.spec.get("basePath", "")
            schemes = self.spec.get("schemes", ["https"])
            if host:
                base_url = f"{schemes[0]}://{host}{base_path}"

        return title, version, base_url

    def parse_security_schemes(self) -> list[ApiSecurityScheme]:
        """Extract declared authentication schemes."""
        schemes: list[ApiSecurityScheme] = []

        if self.is_openapi3:
            components = self.spec.get("components", {})
            raw_schemes = components.get("securitySchemes", {})
        else:
            raw_schemes = self.spec.get("securityDefinitions", {})

        for name, data in raw_schemes.items():
            if not isinstance(data, dict):
                continue
            scheme_type = data.get("type", "unknown")
            in_loc = data.get("in")
            scheme = data.get("scheme")
            bearer_format = data.get("bearerFormat")

            schemes.append(
                ApiSecurityScheme(
                    name=name,
                    scheme_type=scheme_type,
                    in_location=in_loc,
                    scheme=scheme,
                    bearer_format=bearer_format,
                )
            )

        return schemes

    def _resolve_schema_properties(self, schema: dict[str, Any]) -> list[str]:
        """Extract all property names from an object schema."""
        properties: list[str] = []
        if not isinstance(schema, dict):
            return properties

        props = schema.get("properties", {})
        if isinstance(props, dict):
            properties.extend(props.keys())

        # Check allOf, anyOf, oneOf
        for combiner in ("allOf", "anyOf", "oneOf"):
            if combiner in schema and isinstance(schema[combiner], list):
                for sub in schema[combiner]:
                    properties.extend(self._resolve_schema_properties(sub))

        return list(set(properties))

    def parse_endpoints(self) -> list[ApiEndpoint]:
        """Extract and normalize all operations across all paths."""
        endpoints: list[ApiEndpoint] = []
        paths = self.spec.get("paths", {})
        global_security = self.spec.get("security", [])

        sensitive_param_keywords = (
            "token",
            "api_key",
            "apikey",
            "secret",
            "password",
            "auth",
            "access_token",
            "key",
        )

        for path, path_item in paths.items():
            if not isinstance(path_item, dict):
                continue

            path_params = path_item.get("parameters", [])

            for method in ("get", "post", "put", "delete", "patch", "options", "head"):
                operation = path_item.get(method)
                if not isinstance(operation, dict):
                    continue

                # 1. Determine Authentication status
                # If operation specifies security: [], it overrides global security to unauthenticated.
                # If operation has security with items, it is authenticated.
                # If operation does not specify security, it inherits global security.
                if "security" in operation:
                    op_security = operation["security"]
                    is_auth = len(op_security) > 0
                    sec_schemes = [
                        list(req.keys())[0] for req in op_security if isinstance(req, dict) and req
                    ]
                else:
                    is_auth = len(global_security) > 0
                    sec_schemes = [
                        list(req.keys())[0]
                        for req in global_security
                        if isinstance(req, dict) and req
                    ]

                # 2. Extract parameters
                all_params_raw = list(path_params) + operation.get("parameters", [])
                parameters: list[ApiParameter] = []
                seen_params = set()

                for p in all_params_raw:
                    if not isinstance(p, dict):
                        continue
                    p_name = p.get("name", "")
                    p_in = p.get("in", "query")
                    if not p_name or (p_name, p_in) in seen_params:
                        continue
                    seen_params.add((p_name, p_in))

                    p_required = bool(p.get("required", False))
                    p_desc = p.get("description")
                    p_type = p.get("type") or p.get("schema", {}).get("type", "string")

                    is_sensitive = any(k in p_name.lower() for k in sensitive_param_keywords)

                    parameters.append(
                        ApiParameter(
                            name=p_name,
                            in_location=p_in,
                            required=p_required,
                            schema_type=str(p_type),
                            sensitive=is_sensitive,
                            description=p_desc,
                        )
                    )

                # 3. Extract request body schema properties
                body_properties: list[str] = []
                if self.is_openapi3:
                    req_body = operation.get("requestBody", {})
                    if isinstance(req_body, dict):
                        content = req_body.get("content", {})
                        for mime in ("application/json", "application/x-www-form-urlencoded"):
                            if mime in content and isinstance(content[mime], dict):
                                schema = content[mime].get("schema", {})
                                body_properties.extend(self._resolve_schema_properties(schema))
                elif self.is_swagger2:
                    for p in all_params_raw:
                        if isinstance(p, dict) and p.get("in") == "body":
                            schema = p.get("schema", {})
                            body_properties.extend(self._resolve_schema_properties(schema))

                # 4. Response codes
                responses = operation.get("responses", {})
                response_codes = (
                    [str(c) for c in responses.keys()] if isinstance(responses, dict) else []
                )

                endpoints.append(
                    ApiEndpoint(
                        path=path,
                        method=method.upper(),
                        summary=operation.get("summary"),
                        description=operation.get("description"),
                        operation_id=operation.get("operationId"),
                        tags=operation.get("tags", []),
                        authenticated=is_auth,
                        security_schemes=sec_schemes,
                        parameters=parameters,
                        request_body_properties=list(set(body_properties)),
                        response_codes=response_codes,
                        is_deprecated=bool(operation.get("deprecated", False)),
                    )
                )

        return endpoints


class GraphQLSchemaParser:
    """Parses GraphQL introspection query responses into API endpoints."""

    def __init__(self, raw_content: str | dict[str, Any]) -> None:
        if isinstance(raw_content, str):
            try:
                data = json.loads(raw_content)
            except Exception:
                data = {}
        else:
            data = raw_content or {}

        # Resolve schema wrapper
        if "data" in data and isinstance(data["data"], dict):
            self.schema = data["data"].get("__schema", {})
        else:
            self.schema = data.get("__schema", data)

    def parse_endpoints(self) -> list[ApiEndpoint]:
        """Convert GraphQL query and mutation fields into synthetic ApiEndpoints."""
        endpoints: list[ApiEndpoint] = []
        types = self.schema.get("types", [])
        if not isinstance(types, list):
            return []

        type_map = {t.get("name"): t for t in types if isinstance(t, dict) and t.get("name")}

        # 1. Queries
        query_type_info = self.schema.get("queryType")
        query_type_name = (
            query_type_info.get("name") if isinstance(query_type_info, dict) else "Query"
        )
        query_type = type_map.get(query_type_name, {})

        for field in query_type.get("fields", []) or []:
            if not isinstance(field, dict):
                continue
            name = field.get("name")
            desc = field.get("description")
            args = field.get("args", [])
            params = [
                ApiParameter(
                    name=a.get("name", ""),
                    in_location="query",
                    required=False,
                    schema_type="graphql_arg",
                )
                for a in args
                if isinstance(a, dict) and a.get("name")
            ]

            endpoints.append(
                ApiEndpoint(
                    path=f"/graphql?query={name}",
                    method="POST",
                    summary=f"GraphQL Query: {name}",
                    description=desc,
                    tags=["GraphQL", "Query"],
                    authenticated=False,  # Checked by auditor
                    parameters=params,
                )
            )

        # 2. Mutations
        mutation_type_info = self.schema.get("mutationType")
        if isinstance(mutation_type_info, dict):
            mutation_type_name = mutation_type_info.get("name", "Mutation")
            mutation_type = type_map.get(mutation_type_name, {})

            for field in mutation_type.get("fields", []) or []:
                if not isinstance(field, dict):
                    continue
                name = field.get("name")
                desc = field.get("description")
                args = field.get("args", [])
                params = [
                    ApiParameter(
                        name=a.get("name", ""),
                        in_location="body",
                        required=False,
                        schema_type="graphql_input",
                    )
                    for a in args
                    if isinstance(a, dict) and a.get("name")
                ]

                endpoints.append(
                    ApiEndpoint(
                        path=f"/graphql?mutation={name}",
                        method="POST",
                        summary=f"GraphQL Mutation: {name}",
                        description=desc,
                        tags=["GraphQL", "Mutation"],
                        authenticated=False,
                        parameters=params,
                    )
                )

        return endpoints
