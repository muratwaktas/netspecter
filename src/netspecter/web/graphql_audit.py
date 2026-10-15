"""
NetSpecter GraphQL Security Auditor.
Inspired by PayloadsAllTheThings GraphQL Injection methodologies and OWASP API Security Top 10.
Detects production introspection exposure, query batching amplification attacks,
and schema suggestion leakage across common GraphQL endpoints.
"""

from __future__ import annotations

import json

import httpx

from netspecter.core.models import RiskSeverity, WebFinding

COMMON_GRAPHQL_PATHS = [
    "/graphql",
    "/api/graphql",
    "/v1/graphql",
    "/query",
    "/graph",
    "/api/query",
]


async def audit_graphql_endpoint(
    client: httpx.AsyncClient,
    base_url: str,
    custom_path: str | None = None,
) -> list[WebFinding]:
    """
    Discovers and audits GraphQL services for OWASP API Security flaws.
    """
    findings: list[WebFinding] = []
    base = base_url.rstrip("/")
    paths_to_check = [custom_path] if custom_path else COMMON_GRAPHQL_PATHS

    discovered_endpoints: list[str] = []

    for path in paths_to_check:
        endpoint_url = f"{base}{path}" if path.startswith("/") else f"{base}/{path}"
        try:
            # Probe endpoint with basic typename query
            probe_query = {"query": "query { __typename }"}
            resp = await client.post(endpoint_url, json=probe_query, timeout=4.0)

            if resp.status_code in (200, 400):
                resp_text = resp.text
                if "__typename" in resp_text or "errors" in resp_text or "data" in resp_text:
                    discovered_endpoints.append(endpoint_url)
        except Exception:
            continue

    for endpoint in discovered_endpoints:
        # 1. Introspection Query Audit
        try:
            intro_query = {"query": "query { __schema { queryType { name } types { name } } }"}
            intro_resp = await client.post(endpoint, json=intro_query, timeout=5.0)

            if intro_resp.status_code == 200:
                try:
                    data = intro_resp.json()
                    types = data.get("data", {}).get("__schema", {}).get("types", [])
                    if types and len(types) > 0:
                        type_count = len(types)
                        findings.append(
                            WebFinding(
                                category="API Security Misconfiguration",
                                title="GraphQL Introspection Query Enabled in Production",
                                severity=RiskSeverity.MEDIUM,
                                endpoint=endpoint,
                                description=(
                                    f"GraphQL schema introspection is fully enabled ({type_count} types exposed). "
                                    "Introspection allows external attackers to map the entire data schema, queries, "
                                    "mutations, internal relations, and sensitive hidden fields."
                                ),
                                evidence=f"POST {endpoint} returned __schema with {type_count} types.",
                                remediation="Disable GraphQL schema introspection in production deployments. Restrict schema exploration to authorized developer environments.",
                                owasp_tag="A05:2021-Security Misconfiguration",
                                cwe_id="CWE-200",
                            )
                        )
                except json.JSONDecodeError:
                    pass
        except Exception:
            pass

        # 2. Batching / Query Amplification Audit (Array-based batching)
        try:
            batch_query = [
                {"query": "query { __typename }"},
                {"query": "query { __typename }"},
            ]
            batch_resp = await client.post(endpoint, json=batch_query, timeout=4.0)
            if batch_resp.status_code == 200:
                try:
                    batch_data = batch_resp.json()
                    if isinstance(batch_data, list) and len(batch_data) == 2:
                        findings.append(
                            WebFinding(
                                category="Denial of Service / Brute Force",
                                title="GraphQL Array-Based Query Batching Allowed (Amplification Risk)",
                                severity=RiskSeverity.LOW,
                                endpoint=endpoint,
                                description=(
                                    "The GraphQL engine accepts array-based query batching without limiting batch size. "
                                    "Attackers can leverage batching to bypass rate limiting, perform high-speed credential brute forcing, "
                                    "or cause Resource Exhaustion (DoS)."
                                ),
                                evidence=f"POST {endpoint} processed an array batch of 2 queries successfully.",
                                remediation="Disable array query batching or enforce strict rate limiting and batch size limits (e.g., maximum 5 queries per batch).",
                                owasp_tag="A04:2021-Insecure Design",
                                cwe_id="CWE-400",
                            )
                        )
                except json.JSONDecodeError:
                    pass
        except Exception:
            pass

        # 3. Field Suggestion Leakage Audit (Clairvoyance / Did you mean?)
        try:
            suggest_query = {"query": "query { __netspecterCanaryUnlikelyField123 }"}
            suggest_resp = await client.post(endpoint, json=suggest_query, timeout=4.0)
            if "Did you mean" in suggest_resp.text:
                findings.append(
                    WebFinding(
                        category="Information Disclosure",
                        title="GraphQL Field Suggestion Leakage ('Did you mean?')",
                        severity=RiskSeverity.LOW,
                        endpoint=endpoint,
                        description=(
                            "The GraphQL server suggests valid field names when invalid fields are queried. "
                            "Even if introspection is disabled, automated tools can reconstruct the entire schema using suggestion brute-forcing."
                        ),
                        evidence=suggest_resp.text[:200],
                        remediation="Disable field suggestions in production (e.g. using graphql-disable-suggestions middleware or production server flags).",
                        owasp_tag="A05:2021-Security Misconfiguration",
                        cwe_id="CWE-200",
                    )
                )
        except Exception:
            pass

    return findings
