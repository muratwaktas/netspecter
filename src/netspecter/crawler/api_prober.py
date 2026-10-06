"""API and Schema Surface Prober.

Audits target web applications for exposed Swagger/OpenAPI documentation,
GraphQL schema introspection, and Spring Boot Actuators.
"""

from __future__ import annotations

import asyncio
from urllib.parse import urljoin, urlparse

import httpx

from netspecter.core.http import create_http_client
from netspecter.core.logger import get_logger
from netspecter.core.models import ApiSpecFinding, RiskSeverity, WebFinding

logger = get_logger("crawler.api_prober")

API_PROBE_TARGETS = [
    # OpenAPI / Swagger
    ("/openapi.json", "OpenAPI Specification (JSON)", "json"),
    ("/swagger.json", "Swagger 2.0 Specification (JSON)", "json"),
    ("/v2/api-docs", "SpringFox Swagger v2 (JSON)", "json"),
    ("/v3/api-docs", "SpringDoc OpenAPI v3 (JSON)", "json"),
    ("/swagger-ui.html", "Swagger UI HTML Console", "html"),
    ("/swagger-ui/index.html", "Swagger UI Interactive Docs", "html"),
    ("/docs", "API Documentation (Swagger/ReDoc)", "html"),
    ("/api-docs", "API Documentation Index", "html"),
    # Spring Boot Actuator
    ("/actuator", "Spring Boot Actuator Root", "actuator"),
    ("/actuator/health", "Spring Boot Health Indicator", "actuator"),
    ("/actuator/env", "Spring Boot Environment Config", "actuator_env"),
]

GRAPHQL_PROBE_PATHS = [
    "/graphql",
    "/api/graphql",
    "/graphiql",
]

# Standard GraphQL Introspection query
INTROSPECTION_QUERY = {"query": "{ __schema { types { name } } }"}


class ApiSurfaceProber:
    """Probes target web applications for unauthenticated API schema disclosures."""

    def __init__(self, base_url: str, timeout: float = 8.0, proxy: str | None = None) -> None:
        parsed = urlparse(base_url)
        self.root_url = f"{parsed.scheme}://{parsed.netloc}"
        self.timeout = timeout
        self.proxy = proxy

    async def probe(
        self, client: httpx.AsyncClient | None = None
    ) -> tuple[list[ApiSpecFinding], list[WebFinding]]:
        """Probe common API specification and diagnostic endpoints.

        Returns:
            tuple[list[ApiSpecFinding], list[WebFinding]]
        """
        findings: list[WebFinding] = []
        api_surfaces: list[ApiSpecFinding] = []

        local_client = client is None
        c = client or create_http_client(
            verify_ssl=False,
            timeout=self.timeout,
            proxy=self.proxy,
        )

        try:

            async def _probe_swagger(
                path: str, desc: str, check_type: str
            ) -> tuple[ApiSpecFinding | None, WebFinding | None]:
                probe_url = urljoin(self.root_url, path)
                try:
                    res = await c.get(probe_url, timeout=self.timeout)
                    if res.status_code == 200:
                        content_type = res.headers.get("content-type", "").lower()
                        text = res.text

                        is_valid = False
                        severity = RiskSeverity.MEDIUM
                        vuln_title = f"Exposed {desc}"

                        if check_type == "json" and ("openapi" in text or "swagger" in text):
                            is_valid = True
                            severity = RiskSeverity.MEDIUM
                        elif check_type == "html" and (
                            "swagger-ui" in text.lower() or "redoc" in text.lower()
                        ):
                            is_valid = True
                            severity = RiskSeverity.LOW
                        elif check_type == "actuator" and "_links" in text:
                            is_valid = True
                            severity = RiskSeverity.HIGH
                            vuln_title = "Exposed Spring Boot Actuator Endpoints"
                        elif check_type == "actuator_env" and (
                            "propertySources" in text or "systemProperties" in text
                        ):
                            is_valid = True
                            severity = RiskSeverity.CRITICAL
                            vuln_title = "Exposed Spring Boot Environment Variables (/actuator/env)"

                        if is_valid:
                            spec = ApiSpecFinding(
                                endpoint=probe_url,
                                spec_type=desc,
                                status_code=res.status_code,
                                exposed=True,
                                details=f"Returned {len(text)} bytes with Content-Type: {content_type}",
                            )
                            finding = WebFinding(
                                category="Information Disclosure",
                                title=vuln_title,
                                severity=severity,
                                endpoint=probe_url,
                                description=(
                                    f"Publicly accessible {desc} detected at {probe_url}. "
                                    "Exposing internal API schemas or metrics provides attackers with an "
                                    "exact blueprint of API methods, parameters, and sensitive structures."
                                ),
                                evidence=f"HTTP 200 OK | Content-Type: {content_type}\nSnippet: {text[:200]}...",
                                remediation=(
                                    "Disable or restrict public access to API documentation and actuator "
                                    "diagnostic endpoints in production environments."
                                ),
                                owasp_tag="A05:2021-Security Misconfiguration",
                                cwe_id="CWE-200"
                                if severity != RiskSeverity.CRITICAL
                                else "CWE-538",
                            )
                            return spec, finding
                except Exception as e:
                    logger.debug(f"API probe failed for {probe_url}: {e}")
                return None, None

            async def _probe_graphql(gpath: str) -> tuple[ApiSpecFinding | None, WebFinding | None]:
                gql_url = urljoin(self.root_url, gpath)
                try:
                    res = await c.post(gql_url, json=INTROSPECTION_QUERY, timeout=self.timeout)
                    if res.status_code == 200:
                        text = res.text
                        if "__schema" in text and "types" in text:
                            spec = ApiSpecFinding(
                                endpoint=gql_url,
                                spec_type="GraphQL API (Introspection Enabled)",
                                status_code=res.status_code,
                                exposed=True,
                                details="GraphQL Introspection Query returned complete schema types.",
                            )
                            finding = WebFinding(
                                category="Information Disclosure",
                                title="GraphQL Schema Introspection Enabled",
                                severity=RiskSeverity.MEDIUM,
                                endpoint=gql_url,
                                description=(
                                    f"GraphQL endpoint at {gql_url} permits full schema introspection queries. "
                                    "Attackers can reconstruct all queries, mutations, data types, and internal fields."
                                ),
                                evidence=f"Introspection query response snippet: {text[:250]}...",
                                remediation=(
                                    "Disable schema introspection in production GraphQL servers "
                                    "(e.g., Apollo Server, GraphQL-Java, Graphene)."
                                ),
                                owasp_tag="A05:2021-Security Misconfiguration",
                                cwe_id="CWE-200",
                            )
                            return spec, finding
                except Exception as e:
                    logger.debug(f"GraphQL probe failed for {gql_url}: {e}")
                return None, None

            # Concurrently probe all endpoints in parallel
            tasks = [
                _probe_swagger(path, desc, check_type)
                for path, desc, check_type in API_PROBE_TARGETS
            ] + [_probe_graphql(gpath) for gpath in GRAPHQL_PROBE_PATHS]

            results = await asyncio.gather(*tasks, return_exceptions=True)
            for r in results:
                if isinstance(r, tuple) and r[0] is not None:
                    api_surfaces.append(r[0])
                    if r[1] is not None:
                        findings.append(r[1])

        finally:
            if local_client:
                await c.aclose()

        return api_surfaces, findings
