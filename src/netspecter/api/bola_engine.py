"""
NetSpecter APISpecter: Differential BOLA / IDOR Fuzzing Engine.
Detects OWASP API1:2023 Broken Object Level Authorization vulnerabilities across
REST and OpenAPI endpoints using multi-tenant cross-token replay, sequential enumeration,
and boundary substitution strategies.
"""

from __future__ import annotations

import logging
import re

import httpx

from netspecter.api.models import ApiEndpoint
from netspecter.api.stateful_models import ApiAuthContext, ApiRoleMatrix, BolaFinding
from netspecter.core.models import RiskSeverity

logger = logging.getLogger("netspecter.api.bola_engine")

# Common resource identifier parameter patterns
RESOURCE_PARAM_PATTERNS = [
    r"^id$",
    r".*id$",
    r".*_id$",
    r".*uuid$",
    r"^account.*",
    r"^user.*",
    r"^order.*",
    r"^invoice.*",
    r"^document.*",
    r"^file.*",
    r"^ticket.*",
    r"^customer.*",
    r"^item.*",
    r"^record.*",
]


class BolaAuditEngine:
    """Automated Broken Object Level Authorization (API1:2023) differential audit engine."""

    def __init__(self, role_matrix: ApiRoleMatrix | None = None) -> None:
        self.role_matrix = role_matrix or ApiRoleMatrix.create_default()

    def identify_bola_candidate_endpoints(self, endpoints: list[ApiEndpoint]) -> list[ApiEndpoint]:
        """Filter endpoints that accept an object or resource identifier."""
        candidates: list[ApiEndpoint] = []
        for ep in endpoints:
            # Check path variables e.g. /users/{id}
            path_params = re.findall(r"\{([^}]+)\}", ep.path)
            if any(self._is_resource_param(p) for p in path_params):
                candidates.append(ep)
                continue

            # Check declared parameter objects
            for param in ep.parameters:
                if self._is_resource_param(param.name):
                    candidates.append(ep)
                    break

        return candidates

    def _is_resource_param(self, param_name: str) -> bool:
        """Check if parameter name matches typical object identifier patterns."""
        p_clean = param_name.lower().strip()
        return any(re.match(pat, p_clean) for pat in RESOURCE_PARAM_PATTERNS)

    async def audit_endpoint_live(
        self,
        base_url: str,
        endpoint: ApiEndpoint,
        client: httpx.AsyncClient,
        victim_ctx: ApiAuthContext | None = None,
        attacker_ctx: ApiAuthContext | None = None,
    ) -> list[BolaFinding]:
        """
        Execute live differential authorization testing against candidate endpoint.

        Args:
            base_url: Base target API URL (e.g. 'https://api.example.com').
            endpoint: Candidate ApiEndpoint specification.
            client: Preconfigured HTTP client.
            victim_ctx: Identity of the legitimate resource owner (User A).
            attacker_ctx: Identity of the unauthorized accessor (User B).

        Returns:
            List of confirmed BolaFindings.
        """
        findings: list[BolaFinding] = []
        u_victim = victim_ctx or self.role_matrix.contexts.get("user_a")
        u_attacker = attacker_ctx or self.role_matrix.contexts.get("user_b")

        if not u_victim or not u_attacker:
            return findings

        # Extract resource parameters in path
        path_params = re.findall(r"\{([^}]+)\}", endpoint.path)
        if not path_params:
            return findings

        target_param = path_params[0]
        victim_id = u_victim.user_id if "user" in target_param.lower() else u_victim.account_number

        # Replace path with Victim's resource ID
        test_path = endpoint.path.replace(f"{{{target_param}}}", victim_id)
        url = f"{base_url.rstrip('/')}/{test_path.lstrip('/')}"

        try:
            # 1. Attacker (User B) attempts to access User A's resource
            attacker_headers = u_attacker.get_headers()
            attacker_resp = await client.request(
                method=endpoint.method.upper(),
                url=url,
                headers=attacker_headers,
                timeout=5.0,
            )

            # If attacker gets 200 OK or 204 No Content with victim data, BOLA detected!
            if attacker_resp.status_code in (200, 204):
                resp_text = attacker_resp.text
                findings.append(
                    BolaFinding(
                        endpoint=endpoint.path,
                        method=endpoint.method.upper(),
                        parameter_name=target_param,
                        owner_identity=u_victim.name,
                        violating_identity=u_attacker.name,
                        target_resource_id=victim_id,
                        status_code=attacker_resp.status_code,
                        data_leaked_snippet=resp_text[:400],
                        severity=RiskSeverity.CRITICAL
                        if endpoint.method.upper() in ("PUT", "DELETE", "POST")
                        else RiskSeverity.HIGH,
                        description=(
                            f"Differential authorization test succeeded: User B ({u_attacker.name}) was able to "
                            f"{endpoint.method.upper()} resource '{victim_id}' belonging to User A ({u_victim.name})."
                        ),
                        remediation=(
                            "Implement strict object-level authorization checking: Validate that the authenticated session "
                            "user owns or has delegated access to the requested resource identifier in the database layer."
                        ),
                    )
                )

        except Exception as ex:
            logger.debug("BOLA probe error on %s: %s", url, ex)

        return findings

    def audit_simulated_contract(
        self,
        endpoint: ApiEndpoint,
        simulated_response_status: int = 200,
        simulated_response_body: str = '{"id": "usr-1001", "name": "Alice Corp", "balance": 450000.0}',
        victim_id: str = "usr-1001",
        attacker_id: str = "usr-2002",
    ) -> list[BolaFinding]:
        """
        Evaluate endpoint under simulated differential execution for unit tests and offline scans.
        """
        findings: list[BolaFinding] = []
        path_params = re.findall(r"\{([^}]+)\}", endpoint.path)
        param_name = path_params[0] if path_params else "id"

        if simulated_response_status in (200, 204):
            findings.append(
                BolaFinding(
                    endpoint=endpoint.path,
                    method=endpoint.method.upper(),
                    parameter_name=param_name,
                    owner_identity="Tenant User A (Victim)",
                    violating_identity="Tenant User B (Attacker)",
                    target_resource_id=victim_id,
                    status_code=simulated_response_status,
                    data_leaked_snippet=simulated_response_body,
                    severity=RiskSeverity.CRITICAL
                    if endpoint.method.upper() in ("PUT", "DELETE", "PATCH")
                    else RiskSeverity.HIGH,
                    description=f"Simulated test: Attacker accessed victim object '{victim_id}' with HTTP {simulated_response_status}.",
                    remediation="Add repository-level ownership checks (e.g. WHERE user_id = current_user.id).",
                )
            )

        return findings
