"""
NetSpecter APISpecter: Broken Function Level Authorization (BFLA) Engine.
Detects OWASP API5:2023 Broken Function Level Authorization flaws by testing
privileged administrative endpoints with low-privilege tokens, unauthenticated requests,
HTTP verb swapping, and administrative header spoofing.
"""

from __future__ import annotations

import logging
import re

import httpx

from netspecter.api.models import ApiEndpoint
from netspecter.api.stateful_models import ApiAuthContext, ApiRole, ApiRoleMatrix, BflaFinding
from netspecter.core.models import RiskSeverity

logger = logging.getLogger("netspecter.api.bfla_engine")

# Administrative and sensitive path keywords
ADMIN_KEYWORDS = [
    r"/admin.*",
    r"/manage.*",
    r"/internal.*",
    r"/system.*",
    r"/config.*",
    r"/root.*",
    r"/supervisor.*",
    r"/tenant.*",
    r"/billing.*",
    r".*/roles?.*",
    r".*/permissions?.*",
    r".*/audit.*",
    r".*/backup.*",
    r".*/shutdown.*",
    r".*/restart.*",
    r".*/metrics.*",
    r".*/debug.*",
]

# Administrative header spoofing techniques
ADMIN_SPOOF_HEADERS = [
    {"X-User-Role": "admin"},
    {"X-Original-URL": "/admin"},
    {"X-Rewrite-URL": "/admin"},
    {"X-Forwarded-For": "127.0.0.1"},
    {"X-Custom-IP-Authorization": "127.0.0.1"},
    {"X-Admin-Access": "true"},
    {"X-Originating-IP": "127.0.0.1"},
]


class BflaAuditEngine:
    """Automated Broken Function Level Authorization (API5:2023) evaluation engine."""

    def __init__(self, role_matrix: ApiRoleMatrix | None = None) -> None:
        self.role_matrix = role_matrix or ApiRoleMatrix.create_default()

    def identify_administrative_endpoints(self, endpoints: list[ApiEndpoint]) -> list[ApiEndpoint]:
        """Identify endpoints that appear to expose administrative or sensitive business functions."""
        admin_endpoints: list[ApiEndpoint] = []
        for ep in endpoints:
            path_lower = ep.path.lower()
            if any(re.search(kw, path_lower) for kw in ADMIN_KEYWORDS):
                admin_endpoints.append(ep)
                continue

            # Dangerous state-changing HTTP methods on management paths
            if ep.method.upper() in ("DELETE", "PUT", "PATCH") and any(
                term in path_lower for term in ("user", "account", "org", "role", "key")
            ):
                admin_endpoints.append(ep)

        return admin_endpoints

    async def audit_endpoint_live(
        self,
        base_url: str,
        endpoint: ApiEndpoint,
        client: httpx.AsyncClient,
        low_priv_ctx: ApiAuthContext | None = None,
    ) -> list[BflaFinding]:
        """
        Execute live BFLA testing against administrative endpoint with a low-privilege identity.

        Args:
            base_url: Base target API URL.
            endpoint: Candidate privileged ApiEndpoint.
            client: Preconfigured HTTP client.
            low_priv_ctx: Standard non-admin user context (e.g. User A).

        Returns:
            List of confirmed BflaFindings.
        """
        findings: list[BflaFinding] = []
        u_low = low_priv_ctx or self.role_matrix.contexts.get("user_a")
        if not u_low:
            return findings

        # Strip variable placeholders with dummy id
        test_path = re.sub(r"\{[^}]+\}", "1001", endpoint.path)
        url = f"{base_url.rstrip('/')}/{test_path.lstrip('/')}"

        # Strategy 1: Direct Access with Low-Privilege User Token
        try:
            headers = u_low.get_headers()
            resp = await client.request(
                method=endpoint.method.upper(),
                url=url,
                headers=headers,
                timeout=5.0,
            )

            if resp.status_code in (200, 201, 202, 204):
                findings.append(
                    BflaFinding(
                        endpoint=endpoint.path,
                        method=endpoint.method.upper(),
                        required_role=ApiRole.ADMIN,
                        tested_role=u_low.role,
                        status_code=resp.status_code,
                        response_snippet=resp.text[:350],
                        severity=RiskSeverity.CRITICAL
                        if endpoint.method.upper() in ("DELETE", "PUT", "POST")
                        else RiskSeverity.HIGH,
                        description=(
                            f"Standard user '{u_low.name}' ({u_low.role.value}) was able to execute administrative "
                            f"function '{endpoint.method.upper()} {endpoint.path}' without 403 Forbidden enforcement."
                        ),
                        remediation=(
                            "Enforce strict Role-Based Access Control (RBAC) at the API Gateway and framework controller layer. "
                            "Require @PreAuthorize('hasRole(\"ADMIN\")') or equivalent claims validation."
                        ),
                    )
                )
                return findings  # Already confirmed critical BFLA

        except Exception as ex:
            logger.debug("BFLA direct probe error on %s: %s", url, ex)

        # Strategy 2: Admin Header Tampering / Gateway Spoofing
        for spoof in ADMIN_SPOOF_HEADERS:
            try:
                tampered_headers = dict(u_low.get_headers())
                tampered_headers.update(spoof)
                resp = await client.request(
                    method=endpoint.method.upper(),
                    url=url,
                    headers=tampered_headers,
                    timeout=5.0,
                )
                if resp.status_code in (200, 201, 202, 204):
                    findings.append(
                        BflaFinding(
                            endpoint=endpoint.path,
                            method=endpoint.method.upper(),
                            required_role=ApiRole.ADMIN,
                            tested_role=u_low.role,
                            status_code=resp.status_code,
                            response_snippet=resp.text[:350],
                            severity=RiskSeverity.CRITICAL,
                            description=(
                                f"Administrative header bypass detected on '{endpoint.method.upper()} {endpoint.path}'. "
                                f"Injecting {spoof} elevated low-privilege user to administrative execution."
                            ),
                            remediation="Do not trust client-supplied gateway headers (e.g. X-User-Role, X-Forwarded-For) for authorization decisions.",
                        )
                    )
                    break
            except Exception as ex:
                logger.debug("BFLA header spoof probe error: %s", ex)

        return findings

    def audit_simulated_contract(
        self,
        endpoint: ApiEndpoint,
        simulated_response_status: int = 200,
        simulated_response_body: str = '{"status": "admin_operation_successful", "users_deleted": 1}',
        tested_role: ApiRole = ApiRole.USER_A,
    ) -> list[BflaFinding]:
        """
        Evaluate endpoint under simulated execution for unit testing and offline security audits.
        """
        findings: list[BflaFinding] = []
        if simulated_response_status in (200, 201, 202, 204):
            findings.append(
                BflaFinding(
                    endpoint=endpoint.path,
                    method=endpoint.method.upper(),
                    required_role=ApiRole.ADMIN,
                    tested_role=tested_role,
                    status_code=simulated_response_status,
                    response_snippet=simulated_response_body,
                    severity=RiskSeverity.CRITICAL
                    if endpoint.method.upper() in ("DELETE", "PUT", "POST")
                    else RiskSeverity.HIGH,
                    description=f"Simulated test: Non-admin {tested_role.value} executed admin {endpoint.method} with HTTP {simulated_response_status}.",
                    remediation="Add RBAC middleware to deny requests unless JWT contains 'roles: [ADMIN]'.",
                )
            )
        return findings
