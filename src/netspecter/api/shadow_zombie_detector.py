"""
NetSpecter APISpecter: Shadow & Zombie API Inventory Detector.
Detects OWASP API9:2023 Improper Inventory Management vulnerabilities by identifying
unmaintained deprecated API versions (Zombie APIs) and undocumented endpoints (Shadow APIs).
"""

from __future__ import annotations

import logging
import re

import httpx

from netspecter.api.models import ApiEndpoint
from netspecter.api.stateful_models import ShadowApiFinding
from netspecter.core.models import RiskSeverity

logger = logging.getLogger("netspecter.api.shadow_zombie_detector")

ZOMBIE_VERSION_PREFIXES = [
    "/v1/",
    "/v2/",
    "/beta/",
    "/v0/",
    "/legacy/",
    "/old/",
    "/dev/",
    "/test/",
    "/staging/",
]
DEBUG_PARAMETERS = ["debug=true", "test=1", "admin=true", "verbose=1", "raw=true", "trace=1"]


class ShadowZombieDetector:
    """Audits API inventory discrepancies, shadow routes, and unmaintained zombie endpoints."""

    def detect_specification_drift(
        self,
        documented_endpoints: list[ApiEndpoint],
        observed_paths: list[str],
    ) -> list[ShadowApiFinding]:
        """
        Compare active network observations against formal OpenAPI contracts to find Shadow APIs.
        """
        findings: list[ShadowApiFinding] = []
        doc_paths = {ep.path.lower().rstrip("/") for ep in documented_endpoints}

        for obs in observed_paths:
            obs_clean = obs.lower().rstrip("/")
            if obs_clean and obs_clean not in doc_paths:
                findings.append(
                    ShadowApiFinding(
                        endpoint=obs,
                        method="GET",
                        is_shadow=True,
                        is_zombie=False,
                        status_code=200,
                        detected_version="undocumented",
                        severity=RiskSeverity.MEDIUM,
                        description=(
                            f"Shadow API endpoint '{obs}' is actively observed in traffic but absent from "
                            "the official OpenAPI documentation repository."
                        ),
                        remediation="Document all production endpoints in the central API catalog or route through API Gateway filtering.",
                    )
                )

        return findings

    async def probe_zombie_versions(
        self,
        base_url: str,
        current_endpoints: list[ApiEndpoint],
        client: httpx.AsyncClient,
        auth_headers: dict[str, str] | None = None,
    ) -> list[ShadowApiFinding]:
        """
        Actively probe candidate zombie versions of existing endpoints to detect unmaintained APIs.
        """
        findings: list[ShadowApiFinding] = []
        tested_paths: set[str] = set()

        for ep in current_endpoints[:15]:  # Sample representative endpoints
            # If endpoint has version e.g. /api/v3/users -> test /api/v1/users, /api/v2/users
            version_match = re.search(r"/(v\d+)/", ep.path)
            if not version_match:
                continue

            curr_ver = version_match.group(1)
            for z_prefix in ZOMBIE_VERSION_PREFIXES:
                if curr_ver in z_prefix:
                    continue  # Skip active current version

                zombie_path = ep.path.replace(f"/{curr_ver}/", z_prefix)
                # Strip path variables
                clean_path = re.sub(r"\{[^}]+\}", "1", zombie_path)

                if clean_path in tested_paths:
                    continue
                tested_paths.add(clean_path)

                url = f"{base_url.rstrip('/')}/{clean_path.lstrip('/')}"
                try:
                    resp = await client.get(url, headers=auth_headers or {}, timeout=4.0)
                    if resp.status_code in (200, 201, 204):
                        findings.append(
                            ShadowApiFinding(
                                endpoint=zombie_path,
                                method="GET",
                                is_zombie=True,
                                is_shadow=False,
                                status_code=resp.status_code,
                                detected_version=z_prefix.strip("/"),
                                severity=RiskSeverity.HIGH,
                                description=(
                                    f"Zombie API version '{z_prefix.strip('/')}' discovered alive on '{zombie_path}'. "
                                    "Deprecated endpoints often lack current security patches, authentication, and WAF rules."
                                ),
                                remediation=f"Decommission deprecated API version {z_prefix.strip('/')} at the reverse proxy layer.",
                            )
                        )
                except Exception as ex:
                    logger.debug("Zombie probe error on %s: %s", url, ex)

        return findings

    def simulate_shadow_detection(self) -> list[ShadowApiFinding]:
        """Simulate shadow and zombie findings for offline test suites."""
        return [
            ShadowApiFinding(
                endpoint="/api/v1/users/export",
                method="GET",
                is_zombie=True,
                status_code=200,
                detected_version="v1",
                severity=RiskSeverity.HIGH,
                description="Deprecated v1 endpoint still exposed and serving customer records.",
                remediation="Decommission v1 routing in API Gateway.",
            ),
            ShadowApiFinding(
                endpoint="/internal/debug/pprof",
                method="GET",
                is_shadow=True,
                status_code=200,
                detected_version="internal",
                severity=RiskSeverity.MEDIUM,
                description="Undocumented internal profiling endpoint exposed on public port.",
                remediation="Block /internal/ paths from external traffic.",
            ),
        ]
