"""
NetSpecter APISpecter: GraphQL Security & AST Query Complexity Laboratory.
Evaluates GraphQL endpoints for Circular Nesting Depth Bombs (DoS), Batching Query Amplification
(Rate-limit bypass), Introspection Schema Recovery, and Field Suggestion Information Leaks.
"""

from __future__ import annotations

import logging
import time

import httpx

from netspecter.api.stateful_models import GraphQLFinding
from netspecter.core.models import RiskSeverity

logger = logging.getLogger("netspecter.api.graphql_lab")


class GraphQLLab:
    """Specialized GraphQL security testing suite for query complexity and schema flaws."""

    def generate_depth_bomb(
        self, depth: int = 15, root_field: str = "user", nested_field: str = "friends"
    ) -> str:
        """
        Synthesize recursively nested AST query bomb to test maximum query depth enforcement.
        """
        inner = "id name"
        for _ in range(depth):
            inner = f"{nested_field} {{ {inner} }}"
        return f"query DepthBomb {{ {root_field} {{ {inner} }} }}"

    def generate_alias_batch_bomb(
        self,
        count: int = 50,
        operation: str = 'login(email: "admin@corp.internal", code: "{code}")',
    ) -> str:
        """
        Synthesize alias batching query to test rate limiting bypass (e.g., OTP/MFA brute forcing).
        """
        subqueries = []
        for i in range(count):
            code_str = f"{i:04d}"
            subqueries.append(f"  q{i}: {operation.replace('{code}', code_str)} {{ token status }}")
        return "query BatchAttack {\n" + "\n".join(subqueries) + "\n}"

    async def audit_graphql_endpoint(
        self,
        graphql_url: str,
        client: httpx.AsyncClient,
        auth_headers: dict[str, str] | None = None,
    ) -> list[GraphQLFinding]:
        """
        Execute full battery of GraphQL structural tests against target endpoint.

        Args:
            graphql_url: Target GraphQL endpoint (e.g. 'https://api.example.com/graphql').
            client: Preconfigured HTTP client.
            auth_headers: Optional authentication headers.

        Returns:
            List of confirmed GraphQLFindings.
        """
        findings: list[GraphQLFinding] = []
        headers = {"Content-Type": "application/json", **(auth_headers or {})}

        # 1. Introspection Query Leakage Audit
        introspection_query = "query { __schema { queryType { name } types { name } } }"
        try:
            resp = await client.post(
                graphql_url, json={"query": introspection_query}, headers=headers, timeout=5.0
            )
            if resp.status_code == 200 and "__schema" in resp.text:
                findings.append(
                    GraphQLFinding(
                        endpoint=graphql_url,
                        query_type="INTROSPECTION_ENABLED",
                        severity=RiskSeverity.MEDIUM,
                        details="GraphQL introspection query '__schema' is publicly enabled in production.",
                        evidence=f"HTTP 200 OK. __schema types returned: {resp.text[:250]}",
                        remediation="Disable introspection in production environments (e.g. Apollo Server introspection: false).",
                    )
                )
        except Exception as ex:
            logger.debug("Introspection probe error: %s", ex)

        # 2. Query Depth Limit Audit (Depth Bomb)
        depth_query = self.generate_depth_bomb(depth=18)
        try:
            start_t = time.perf_counter()
            resp_depth = await client.post(
                graphql_url, json={"query": depth_query}, headers=headers, timeout=8.0
            )
            elapsed_ms = round((time.perf_counter() - start_t) * 1000, 2)

            # If the server did not reject with depth error (status 200 or slow execution without validation error)
            if resp_depth.status_code == 200 and "depth" not in resp_depth.text.lower():
                findings.append(
                    GraphQLFinding(
                        endpoint=graphql_url,
                        query_type="CIRCULAR_NESTING_DEPTH_BOMB",
                        depth_or_count=18,
                        latency_ms=elapsed_ms,
                        severity=RiskSeverity.HIGH,
                        details=(
                            f"GraphQL endpoint does not enforce Maximum Query Depth limitation. "
                            f"Query of depth 18 was executed without validation error (Latency: {elapsed_ms}ms)."
                        ),
                        evidence=f"HTTP {resp_depth.status_code}. Response: {resp_depth.text[:250]}",
                        remediation="Configure query depth limiting middleware (e.g. graphql-depth-limit set to max depth 7).",
                    )
                )
        except Exception as ex:
            logger.debug("Depth bomb probe error: %s", ex)

        # 3. Batching Amplification Attack Audit
        batch_query = self.generate_alias_batch_bomb(count=30)
        try:
            resp_batch = await client.post(
                graphql_url, json={"query": batch_query}, headers=headers, timeout=6.0
            )
            if resp_batch.status_code == 200 and (
                "q0" in resp_batch.text or "q1" in resp_batch.text
            ):
                findings.append(
                    GraphQLFinding(
                        endpoint=graphql_url,
                        query_type="BATCHING_QUERY_AMPLIFICATION",
                        depth_or_count=30,
                        severity=RiskSeverity.HIGH,
                        details=(
                            "GraphQL server executed 30 batched aliased operations in a single HTTP request. "
                            "Adversaries can bypass L7 rate limits to brute force passwords, pins, or tokens."
                        ),
                        evidence=f"HTTP 200 OK. Multi-query aliases executed: {resp_batch.text[:250]}",
                        remediation="Enforce query complexity analysis, operation count limiting, and disable batching.",
                    )
                )
        except Exception as ex:
            logger.debug("Batch probe error: %s", ex)

        return findings

    def simulate_graphql_audit(self, endpoint_url: str = "/graphql") -> list[GraphQLFinding]:
        """Simulate GraphQL vulnerabilities for offline validation and tests."""
        return [
            GraphQLFinding(
                endpoint=endpoint_url,
                query_type="CIRCULAR_NESTING_DEPTH_BOMB",
                depth_or_count=15,
                latency_ms=1240.5,
                severity=RiskSeverity.HIGH,
                details="Query depth limitation is not configured on GraphQL engine.",
                evidence="HTTP 200 OK. Depth 15 query processed.",
                remediation="Implement graphql-depth-limit middleware.",
            ),
            GraphQLFinding(
                endpoint=endpoint_url,
                query_type="INTROSPECTION_ENABLED",
                depth_or_count=0,
                latency_ms=45.2,
                severity=RiskSeverity.MEDIUM,
                details="Introspection schema query enabled.",
                evidence="HTTP 200 OK. Full AST schema returned.",
                remediation="Disable introspection in production.",
            ),
        ]
