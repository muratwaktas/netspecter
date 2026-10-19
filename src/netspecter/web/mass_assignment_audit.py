"""
NetSpecter API Mass Assignment & Parameter Pollution Audit Engine.
Identifies REST API endpoints and form handlers vulnerable to unauthorized privilege
escalation (CWE-915) through unvetted object binding (e.g. role, isAdmin, permissions)
and HTTP Parameter Pollution (HPP).
"""

from __future__ import annotations

import logging
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx

from netspecter.core.models import RiskSeverity, WebFinding

logger = logging.getLogger("netspecter.web.mass_assignment")

PRIVILEGE_KEYS = [
    ("is_admin", True),
    ("isAdmin", True),
    ("role", "admin"),
    ("roles", ["admin"]),
    ("user_type", "administrator"),
    ("is_verified", True),
    ("verified", True),
    ("permissions", ["*"]),
]


def inspect_schema_for_mass_assignment(schema_data: dict[str, Any]) -> list[str]:
    """
    Analyzes JSON schemas (e.g., from OpenAPI/Swagger or JSON responses) for editable privileged fields.
    """
    sensitive_keys = {k[0].lower() for k in PRIVILEGE_KEYS}
    found_keys: list[str] = []

    def _walk(node: Any) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                if str(k).lower() in sensitive_keys:
                    found_keys.append(str(k))
                _walk(v)
        elif isinstance(node, list):
            for item in node:
                _walk(item)

    _walk(schema_data)
    return sorted(set(found_keys))


async def audit_mass_assignment(
    client: httpx.AsyncClient,
    target_url: str,
    timeout: float = 4.0,
) -> list[WebFinding]:
    """
    Probes API endpoints for unconstrained object attribute binding and mass assignment vulnerabilities.
    """
    findings: list[WebFinding] = []
    parsed = urlparse(target_url)

    # Determine candidate endpoints for API testing
    candidates: list[str] = [target_url]
    if not any(
        prefix in parsed.path.lower() for prefix in ["/api", "/v1", "/v2", "/user", "/auth"]
    ):
        for api_prefix in ["/api/v1/user", "/api/user/profile", "/api/account", "/api/profile"]:
            candidates.append(urljoin(target_url, api_prefix))

    # Test candidate endpoints
    for endpoint in candidates[:3]:
        # Probe 1: JSON payload with privilege injection
        json_probe = {
            "email": "audit_probe@example.internal",
            "is_admin": True,
            "role": "admin",
            "verified": True,
        }

        try:
            resp = await client.post(
                endpoint,
                json=json_probe,
                timeout=timeout,
                headers={"Content-Type": "application/json"},
                follow_redirects=False,
            )

            # Check if server accepted and reflected privileged properties
            if (
                resp.status_code in (200, 201)
                and "application/json" in resp.headers.get("content-type", "").lower()
            ):
                try:
                    data = resp.json()
                    reflected_keys = []
                    if isinstance(data, dict):
                        for key in ["is_admin", "isAdmin", "role", "verified"]:
                            if key in data and data[key] in (True, "admin"):
                                reflected_keys.append(f"{key}={data[key]}")

                    if reflected_keys:
                        findings.append(
                            WebFinding(
                                id=f"mass-assignment-{abs(hash(endpoint)) % 100000}",
                                title="API Mass Assignment / Unauthorized Privilege Escalation (CWE-915)",
                                severity=RiskSeverity.HIGH,
                                description=(
                                    f"Endpoint '{endpoint}' automatically binds elevated attributes ({', '.join(reflected_keys)}) "
                                    "sent in the client request body into the application data model. "
                                    "An unauthorized user may assign themselves administrative privileges or bypass verification."
                                ),
                                endpoint=endpoint,
                                owasp_tag="A04:2021-Insecure Design",
                                cwe_id="CWE-915",
                                remediation=(
                                    "Implement explicit Data Transfer Objects (DTOs) with strict field whitelisting. "
                                    "Never bind request parameters directly into database domain models (e.g. use Pydantic/Joi "
                                    "schemas to ignore or forbid internal privilege fields)."
                                ),
                            )
                        )
                except Exception:
                    pass

        except (httpx.RequestError, TimeoutError):
            continue

        # Probe 2: HTTP Parameter Pollution (HPP)
        try:
            hpp_url = f"{endpoint}?role=user&role=admin"
            hpp_resp = await client.get(hpp_url, timeout=timeout, follow_redirects=False)
            if (
                hpp_resp.status_code == 200
                and "application/json" in hpp_resp.headers.get("content-type", "").lower()
            ):
                body = hpp_resp.text.lower()
                if '"role":"admin"' in body or '"role": "admin"' in body:
                    findings.append(
                        WebFinding(
                            id=f"hpp-{abs(hash(endpoint)) % 100000}",
                            title="HTTP Parameter Pollution (HPP) Parameter Override",
                            severity=RiskSeverity.MEDIUM,
                            description=(
                                f"Endpoint '{endpoint}' exhibits parameter precedence override when receiving duplicate query parameters, "
                                "favoring the second parameter (role=admin) over the first (role=user)."
                            ),
                            endpoint=hpp_url,
                            owasp_tag="A03:2021-Injection",
                            cwe_id="CWE-235",
                            remediation=(
                                "Configure web application framework to reject duplicate parameter keys, or explicitly "
                                "validate array handling behavior for query strings."
                            ),
                        )
                    )
        except (httpx.RequestError, TimeoutError):
            pass

    return findings
