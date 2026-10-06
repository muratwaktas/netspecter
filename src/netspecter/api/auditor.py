"""
NetSpecter API Security Auditor.
Evaluates parsed API specifications against the OWASP API Security Top 10 (2023)
to detect Broken Authentication, Mass Assignment, BOLA candidates, and resource exhaustion.
"""

from __future__ import annotations

import logging
import re

from netspecter.api.models import (
    ApiAuditReport,
    ApiEndpoint,
    ApiProtocol,
    ApiSecurityFinding,
    ApiSecurityScheme,
)
from netspecter.core.models import RiskSeverity

logger = logging.getLogger("netspecter.api.auditor")

PUBLIC_PATH_ALLOWLIST = frozenset(
    {
        "/login",
        "/signin",
        "/register",
        "/signup",
        "/forgot-password",
        "/reset-password",
        "/health",
        "/ping",
        "/status",
        "/metrics",
        "/docs",
        "/swagger",
        "/openapi.json",
        "/favicon.ico",
    }
)

MASS_ASSIGNMENT_SENSITIVE_PROPS = frozenset(
    {
        "role",
        "roles",
        "isadmin",
        "is_admin",
        "admin",
        "superuser",
        "permissions",
        "privileges",
        "balance",
        "credit",
        "verified",
        "is_verified",
        "email_verified",
        "password_hash",
        "token_hash",
    }
)

PAGINATION_KEYWORDS = frozenset(
    {
        "limit",
        "offset",
        "page",
        "page_size",
        "pagesize",
        "per_page",
        "perpage",
        "count",
        "size",
        "cursor",
    }
)

SSRF_PARAM_KEYWORDS = frozenset(
    {
        "url",
        "webhook",
        "callback",
        "feed",
        "fetch",
        "target_url",
        "redirect_uri",
        "endpoint_url",
    }
)


class ApiSecurityAuditor:
    """Audits API endpoints and schemas for OWASP API Security Top 10 risks."""

    def __init__(
        self,
        endpoints: list[ApiEndpoint],
        security_schemes: list[ApiSecurityScheme] | None = None,
        spec_source: str = "Unknown",
        api_title: str = "API",
        api_version: str = "1.0.0",
        base_url: str | None = None,
        protocol: ApiProtocol = ApiProtocol.REST_OPENAPI,
    ) -> None:
        self.endpoints = endpoints
        self.security_schemes = security_schemes or []
        self.spec_source = spec_source
        self.api_title = api_title
        self.api_version = api_version
        self.base_url = base_url
        self.protocol = protocol

    def audit(self) -> ApiAuditReport:
        """Run all OWASP API Security Top 10 rules against endpoints."""
        findings: list[ApiSecurityFinding] = []

        unauth_count = 0
        deprecated_count = 0

        # Check for multiple concurrent major API versions (API9)
        major_versions_found: set[str] = set()
        for ep in self.endpoints:
            m = re.search(r"/(v[0-9]+)/", ep.path.lower())
            if m:
                major_versions_found.add(m.group(1))

        if len(major_versions_found) > 1:
            findings.append(
                ApiSecurityFinding(
                    category="API Inventory & Zombie APIs",
                    owasp_api_tag="API9:2023-Improper Inventory Management",
                    cwe_id="CWE-1059",
                    title="Multiple Active Major API Versions Detected (Zombie API Risk)",
                    severity=RiskSeverity.LOW,
                    endpoint="/*",
                    method="ALL",
                    description=(
                        f"The API exposes multiple concurrent major versions: {', '.join(sorted(major_versions_found))}. "
                        "Older versions often lack modern security controls and are frequently targeted by attackers."
                    ),
                    evidence=f"Active versions identified: {sorted(major_versions_found)}",
                    remediation="Deprecate and retire legacy API endpoints once newer versions are published.",
                )
            )

        for ep in self.endpoints:
            if not ep.authenticated:
                unauth_count += 1
            if ep.is_deprecated:
                deprecated_count += 1

            # 1. API2:2023 - Broken Authentication
            self._audit_authentication(ep, findings)

            # 2. API3:2023 - Broken Object Property Level Authorization (Mass Assignment)
            self._audit_mass_assignment(ep, findings)

            # 3. API1:2023 - Broken Object Level Authorization (BOLA Candidates)
            self._audit_bola_candidates(ep, findings)

            # 4. API4:2023 - Unrestricted Resource Consumption (Missing Pagination)
            self._audit_resource_consumption(ep, findings)

            # 5. API7:2023 - Server-Side Request Forgery (SSRF Vectors)
            self._audit_ssrf_parameters(ep, findings)

            # 6. API8:2023 - Security Misconfiguration (Sensitive Parameters in URL Query)
            self._audit_sensitive_query_parameters(ep, findings)

            # 7. API9:2023 - Improper Inventory Management (Deprecated / Internal Endpoints)
            self._audit_inventory_management(ep, findings)

        web_findings = [f.to_web_finding() for f in findings]

        return ApiAuditReport(
            spec_source=self.spec_source,
            api_title=self.api_title,
            api_version=self.api_version,
            protocol=self.protocol,
            base_url=self.base_url,
            total_endpoints=len(self.endpoints),
            unauthenticated_endpoints=unauth_count,
            deprecated_endpoints=deprecated_count,
            security_schemes=self.security_schemes,
            endpoints=self.endpoints,
            api_findings=findings,
            findings=web_findings,
        )

    def _audit_authentication(self, ep: ApiEndpoint, findings: list[ApiSecurityFinding]) -> None:
        """Flag missing authentication on sensitive state-changing or data operations."""
        clean_path = ep.path.split("?")[0].rstrip("/").lower()
        is_public = any(clean_path.endswith(p) for p in PUBLIC_PATH_ALLOWLIST)

        if not ep.authenticated and not is_public:
            if ep.method in ("POST", "PUT", "DELETE", "PATCH"):
                findings.append(
                    ApiSecurityFinding(
                        category="Authentication",
                        owasp_api_tag="API2:2023-Broken Authentication",
                        cwe_id="CWE-306",
                        title=f"Unauthenticated State-Changing Endpoint [{ep.method}]",
                        severity=RiskSeverity.HIGH,
                        endpoint=ep.path,
                        method=ep.method,
                        description=(
                            f"The endpoint '{ep.path}' performs {ep.method} operations without declared "
                            "authentication requirements. Unauthenticated users may modify or delete resources."
                        ),
                        evidence=f"Method: {ep.method} | Declared security: None",
                        remediation="Apply authentication mechanisms (OAuth2, Bearer JWT, API Key) to all non-public endpoints.",
                    )
                )
            else:
                findings.append(
                    ApiSecurityFinding(
                        category="Authentication",
                        owasp_api_tag="API2:2023-Broken Authentication",
                        cwe_id="CWE-306",
                        title=f"Unauthenticated Data Retrieval Endpoint [{ep.method}]",
                        severity=RiskSeverity.LOW,
                        endpoint=ep.path,
                        method=ep.method,
                        description=f"Endpoint '{ep.path}' is accessible without authentication.",
                        evidence=f"Method: {ep.method} | Declared security: None",
                        remediation="Verify whether this data should be publicly accessible or require authenticated sessions.",
                    )
                )

    def _audit_mass_assignment(self, ep: ApiEndpoint, findings: list[ApiSecurityFinding]) -> None:
        """Detect request body schemas allowing user-controlled administrative attributes."""
        if ep.method not in ("POST", "PUT", "PATCH"):
            return

        leaked_props = [
            p
            for p in ep.request_body_properties
            if p.lower().replace("-", "_") in MASS_ASSIGNMENT_SENSITIVE_PROPS
        ]

        if leaked_props:
            findings.append(
                ApiSecurityFinding(
                    category="Object Property Authorization",
                    owasp_api_tag="API3:2023-Broken Object Property Level Authorization",
                    cwe_id="CWE-915",
                    title="Potential Mass Assignment Vulnerability (BOPLA)",
                    severity=RiskSeverity.HIGH,
                    endpoint=ep.path,
                    method=ep.method,
                    description=(
                        f"Endpoint accepts privileged administrative fields in client request body: {', '.join(leaked_props)}. "
                        "Malicious users can tamper with role permissions, account verification, or financial balances."
                    ),
                    evidence=f"Sensitive body properties: {leaked_props}",
                    remediation="Use strict Data Transfer Objects (DTOs) with input field allowlisting. Never bind raw request JSON directly to database models.",
                )
            )

    def _audit_bola_candidates(self, ep: ApiEndpoint, findings: list[ApiSecurityFinding]) -> None:
        """Identify endpoints accepting direct object identifiers in path."""
        # Detect {id}, {userId}, {account_id}, etc.
        id_params = [
            p.name
            for p in ep.parameters
            if p.in_location == "path"
            and ("id" in p.name.lower() or p.name.lower() in ("uuid", "pk"))
        ]

        if id_params and ep.method in ("GET", "PUT", "DELETE", "PATCH"):
            findings.append(
                ApiSecurityFinding(
                    category="Object Level Authorization",
                    owasp_api_tag="API1:2023-Broken Object Level Authorization",
                    cwe_id="CWE-639",
                    title=f"Object Level Authorization (BOLA / IDOR) Risk Vector [{ep.method}]",
                    severity=RiskSeverity.MEDIUM,
                    endpoint=ep.path,
                    method=ep.method,
                    description=(
                        f"Endpoint directly references object IDs in path: {', '.join(id_params)}. "
                        "If the backend fails to validate that the requesting user owns this specific object, "
                        "attackers can manipulate other tenants' records (IDOR)."
                    ),
                    evidence=f"Path parameters: {id_params}",
                    remediation="Enforce robust authorization checks ensuring the authenticated user owns or has explicit permission for the requested resource ID.",
                )
            )

    def _audit_resource_consumption(
        self, ep: ApiEndpoint, findings: list[ApiSecurityFinding]
    ) -> None:
        """Flag collection endpoints lacking pagination controls."""
        if ep.method != "GET":
            return

        clean_path = ep.path.split("?")[0].rstrip("/")
        last_segment = clean_path.split("/")[-1].lower() if clean_path else ""

        # Check if endpoint looks like a collection (e.g. ends with plural noun)
        # and doesn't have an ID placeholder
        is_collection = (
            last_segment.endswith("s")
            and not last_segment.endswith("ss")
            and "{" not in last_segment
            and len(last_segment) > 2
        )

        if is_collection:
            param_names = {p.name.lower() for p in ep.parameters}
            has_pagination = any(k in param_names for k in PAGINATION_KEYWORDS)

            if not has_pagination:
                findings.append(
                    ApiSecurityFinding(
                        category="Resource Consumption",
                        owasp_api_tag="API4:2023-Unrestricted Resource Consumption",
                        cwe_id="CWE-770",
                        title="Collection Endpoint Missing Pagination Parameters",
                        severity=RiskSeverity.MEDIUM,
                        endpoint=ep.path,
                        method=ep.method,
                        description=(
                            f"Collection endpoint '{ep.path}' does not define pagination parameters (e.g. limit, offset, page). "
                            "Requesting large datasets can exhaust backend database memory and cause Denial of Service."
                        ),
                        evidence=f"Parameters present: {list(param_names) or 'None'}",
                        remediation="Implement default pagination limits and maximum allowed page sizes (e.g. limit=50, max=100).",
                    )
                )

    def _audit_ssrf_parameters(self, ep: ApiEndpoint, findings: list[ApiSecurityFinding]) -> None:
        """Identify potential SSRF input vectors."""
        ssrf_params = [
            p.name for p in ep.parameters if any(k in p.name.lower() for k in SSRF_PARAM_KEYWORDS)
        ]

        if ssrf_params:
            findings.append(
                ApiSecurityFinding(
                    category="Server-Side Request Forgery",
                    owasp_api_tag="API7:2023-Server-Side Request Forgery",
                    cwe_id="CWE-918",
                    title="Potential SSRF Input Vector Parameter",
                    severity=RiskSeverity.MEDIUM,
                    endpoint=ep.path,
                    method=ep.method,
                    description=(
                        f"Endpoint accepts URL or callback parameters: {', '.join(ssrf_params)}. "
                        "If the backend fetches these URLs without strict IP/domain allowlisting, "
                        "attackers can access internal services or cloud metadata (169.254.169.254)."
                    ),
                    evidence=f"Suspect parameters: {ssrf_params}",
                    remediation="Validate user-supplied URLs against an allowlist and block requests to internal private RFC 1918 networks.",
                )
            )

    def _audit_sensitive_query_parameters(
        self, ep: ApiEndpoint, findings: list[ApiSecurityFinding]
    ) -> None:
        """Flag credentials and secrets transmitted via URL query string."""
        sensitive_in_query = [
            p.name for p in ep.parameters if p.in_location == "query" and p.sensitive
        ]

        if sensitive_in_query:
            findings.append(
                ApiSecurityFinding(
                    category="Security Misconfiguration",
                    owasp_api_tag="API8:2023-Security Misconfiguration",
                    cwe_id="CWE-598",
                    title="Sensitive Credentials Transmitted in URL Query String",
                    severity=RiskSeverity.MEDIUM,
                    endpoint=ep.path,
                    method=ep.method,
                    description=(
                        f"Endpoint accepts sensitive tokens or keys in GET query parameters: {', '.join(sensitive_in_query)}. "
                        "Query parameters are recorded in plain text in browser histories, proxy caches, and web server access logs."
                    ),
                    evidence=f"Sensitive query parameters: {sensitive_in_query}",
                    remediation="Transmit sensitive credentials in HTTP Authorization headers or request body payloads.",
                )
            )

    def _audit_inventory_management(
        self, ep: ApiEndpoint, findings: list[ApiSecurityFinding]
    ) -> None:
        """Flag deprecated endpoints or internal staging paths exposed in spec."""
        if ep.is_deprecated:
            findings.append(
                ApiSecurityFinding(
                    category="Improper Inventory Management",
                    owasp_api_tag="API9:2023-Improper Inventory Management",
                    cwe_id="CWE-1059",
                    title=f"Deprecated API Endpoint Maintained [{ep.method}]",
                    severity=RiskSeverity.LOW,
                    endpoint=ep.path,
                    method=ep.method,
                    description=f"Endpoint '{ep.path}' is marked as deprecated in the specification.",
                    evidence="deprecated: true",
                    remediation="Retire deprecated endpoints and publish formal sunset timelines to API consumers.",
                )
            )

        internal_keywords = ("/internal/", "/debug/", "/admin/", "/staging/", "/test/")
        if any(k in ep.path.lower() for k in internal_keywords):
            findings.append(
                ApiSecurityFinding(
                    category="Improper Inventory Management",
                    owasp_api_tag="API9:2023-Improper Inventory Management",
                    cwe_id="CWE-200",
                    title=f"Internal / Staging Path Exposed in Public API Spec [{ep.method}]",
                    severity=RiskSeverity.MEDIUM,
                    endpoint=ep.path,
                    method=ep.method,
                    description=f"Internal management or diagnostic path exposed in specification: '{ep.path}'.",
                    evidence=f"Path: {ep.path}",
                    remediation="Remove internal and administrative endpoints from public API contracts.",
                )
            )
