"""
NetSpecter OpenAPI & Swagger Specification Ingestion Engine.
Parses OpenAPI 3.0/3.1 and Swagger 2.0 specifications discovered during reconnaissance.
Extracts API operations, HTTP methods, path variables, query parameters, and JSON request bodies
into first-class DiscoveredEndpoint and InjectionTarget objects for automated fuzzing and audits.
"""

from __future__ import annotations

import json
import logging
from typing import Any
from urllib.parse import urlencode, urljoin

from netspecter.core.models import DiscoveredEndpoint
from netspecter.fuzzer.models import InjectionTarget

logger = logging.getLogger("netspecter.crawler.openapi_parser")


class OpenApiParser:
    """Parses OpenAPI 3.x and Swagger 2.0 specifications into actionable scan targets."""

    def __init__(self, base_url: str, spec_data: dict[str, Any] | str) -> None:
        self.base_url = base_url.rstrip("/")
        if isinstance(spec_data, str):
            try:
                self.spec: dict[str, Any] = json.loads(spec_data)
            except Exception as e:
                logger.warning("Failed to decode OpenAPI JSON string: %s", e)
                self.spec = {}
        else:
            self.spec = spec_data

    def is_valid_spec(self) -> bool:
        """Determines if the parsed structure resembles an OpenAPI or Swagger spec."""
        return "openapi" in self.spec or "swagger" in self.spec or "paths" in self.spec

    def extract_security_schemes(self) -> dict[str, dict[str, Any]]:
        """Extracts declared authentication schemes (Bearer tokens, API Keys, OAuth2)."""
        schemes: dict[str, dict[str, Any]] = {}
        # OpenAPI 3.x
        components = self.spec.get("components", {})
        if isinstance(components, dict):
            sec_schemes = components.get("securitySchemes", {})
            if isinstance(sec_schemes, dict):
                for name, s in sec_schemes.items():
                    if isinstance(s, dict):
                        schemes[str(name)] = s

        # Swagger 2.0
        sec_defs = self.spec.get("securityDefinitions", {})
        if isinstance(sec_defs, dict):
            for name, s in sec_defs.items():
                if isinstance(s, dict) and str(name) not in schemes:
                    schemes[str(name)] = s

        return schemes

    def extract_endpoints(self) -> list[DiscoveredEndpoint]:
        """Extracts all API operations as DiscoveredEndpoint models."""
        endpoints: list[DiscoveredEndpoint] = []
        paths: dict[str, Any] = self.spec.get("paths", {})

        for path_str, path_item in paths.items():
            if not isinstance(path_item, dict):
                continue

            for method_name, op in path_item.items():
                method = method_name.upper()
                if method not in ("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"):
                    continue

                if not isinstance(op, dict):
                    continue

                params: list[str] = []
                query_params: dict[str, str] = {}
                op_params = op.get("parameters", [])

                # Collect parameters
                for p in op_params:
                    if not isinstance(p, dict):
                        continue
                    p_name = p.get("name", "")
                    p_in = p.get("in", "")
                    if p_name:
                        params.append(p_name)
                        if p_in == "query":
                            query_params[p_name] = "test"

                # Collect requestBody parameters (OpenAPI 3.x)
                req_body = op.get("requestBody")
                if isinstance(req_body, dict):
                    content = req_body.get("content", {})
                    if isinstance(content, dict):
                        for media_obj in content.values():
                            if isinstance(media_obj, dict):
                                schema = media_obj.get("schema", {})
                                if isinstance(schema, dict) and "properties" in schema:
                                    for prop_name in schema["properties"].keys():
                                        if prop_name not in params:
                                            params.append(str(prop_name))

                # Replace path variables (e.g. {id} or {user_id} -> 1)
                resolved_path = path_str
                for p_name in params:
                    token = f"{{{p_name}}}"
                    if token in resolved_path:
                        resolved_path = resolved_path.replace(token, "1")

                full_url = urljoin(self.base_url + "/", resolved_path.lstrip("/"))
                if query_params:
                    full_url = f"{full_url}?{urlencode(query_params)}"

                summary = op.get("summary") or op.get("operationId") or resolved_path
                endpoints.append(
                    DiscoveredEndpoint(
                        url=full_url,
                        method=method,
                        status_code=200,
                        title=f"API: {method} {summary}",
                        depth=1,
                        parameters=params,
                        content_type="application/json",
                    )
                )

        logger.info("openapi_parser_extracted endpoints_count=%d", len(endpoints))
        return endpoints

    def extract_injection_targets(self) -> list[InjectionTarget]:
        """Extracts all injectable query, path, and form parameters as InjectionTarget models."""
        targets: list[InjectionTarget] = []
        paths: dict[str, Any] = self.spec.get("paths", {})
        seen_keys: set[str] = set()

        for path_str, path_item in paths.items():
            if not isinstance(path_item, dict):
                continue

            for method_name, op in path_item.items():
                method = method_name.upper()
                if method not in ("GET", "POST", "PUT", "DELETE", "PATCH"):
                    continue

                if not isinstance(op, dict):
                    continue

                op_params = op.get("parameters", [])
                resolved_path = path_str
                # Preliminary path variable substitution
                for p in op_params:
                    if isinstance(p, dict):
                        pn = p.get("name", "")
                        token = f"{{{pn}}}"
                        if token in resolved_path:
                            resolved_path = resolved_path.replace(token, "1")

                full_url = urljoin(self.base_url + "/", resolved_path.lstrip("/"))

                # 1. Query & Path Parameters
                for p in op_params:
                    if not isinstance(p, dict):
                        continue
                    p_name = p.get("name", "")
                    p_in = p.get("in", "")
                    if not p_name:
                        continue

                    key = f"{method}:{full_url}:{p_name}"
                    if key in seen_keys:
                        continue
                    seen_keys.add(key)

                    if p_in in ("query", "path"):
                        target_url = (
                            f"{full_url}?{p_name}=test"
                            if "?" not in full_url
                            else f"{full_url}&{p_name}=test"
                        )
                        targets.append(
                            InjectionTarget(
                                url=target_url,
                                method=method,
                                param_name=p_name,
                                original_value="test",
                            )
                        )

                # 2. Request Body Properties (OpenAPI 3.x schema)
                request_body = op.get("requestBody", {})
                if isinstance(request_body, dict):
                    content = request_body.get("content", {})
                    json_media = content.get("application/json", {})
                    schema = json_media.get("schema", {})
                    properties = schema.get("properties", {})
                    if isinstance(properties, dict):
                        form_inputs = dict.fromkeys(properties, "test")
                        for prop_name in properties:
                            key = f"{method}:{full_url}:{prop_name}"
                            if key not in seen_keys:
                                seen_keys.add(key)
                                targets.append(
                                    InjectionTarget(
                                        url=full_url,
                                        method=method,
                                        param_name=prop_name,
                                        original_value="test",
                                        is_form=(method in ("POST", "PUT", "PATCH")),
                                        form_inputs=form_inputs,
                                    )
                                )

        logger.info("openapi_parser_extracted injection_targets_count=%d", len(targets))
        return targets
