"""Robots.txt Security Analyzer.

Parses robots.txt to discover hidden routes, administrative endpoints,
and sensitive path disclosures.
"""

from __future__ import annotations

import re
from urllib.parse import urlparse

import httpx

from netspecter.core.http import create_http_client
from netspecter.core.logger import get_logger
from netspecter.core.models import RiskSeverity, WebFinding

logger = get_logger("crawler.robots")

# Regex identifying sensitive paths in Disallow entries
SENSITIVE_ROBOT_REGEX = re.compile(
    r"(?i)(admin|backup|secret|private|config|database|dump|db|hidden|dev|staging|internal|api|keys?|tokens?)"
)


class RobotsAnalyzer:
    """Fetches and audits robots.txt directives for security intelligence."""

    def __init__(self, base_url: str, timeout: float = 10.0, proxy: str | None = None) -> None:
        self.base_url = base_url
        self.timeout = timeout
        self.proxy = proxy

    async def analyze(
        self, client: httpx.AsyncClient | None = None
    ) -> tuple[list[str], list[WebFinding]]:
        """Fetch and audit robots.txt from target host.

        Returns:
            tuple[disallowed_paths, list[WebFinding]]
        """
        parsed = urlparse(self.base_url)
        robots_url = f"{parsed.scheme}://{parsed.netloc}/robots.txt"

        disallowed_paths: list[str] = []
        findings: list[WebFinding] = []

        local_client = client is None
        try:
            c = client or create_http_client(
                verify_ssl=False,
                timeout=self.timeout,
                proxy=self.proxy,
            )
            try:
                response = await c.get(robots_url)
                if response.status_code != 200 or not response.text.strip():
                    return [], []

                content = response.text
                lines = content.splitlines()

                # Parse Disallow directives
                sensitive_matches: list[str] = []
                for line in lines:
                    line = line.strip()
                    if line.startswith("#") or not line:
                        continue
                    if ":" in line:
                        directive, _, value = line.partition(":")
                        directive = directive.strip().lower()
                        value = value.strip().split("#")[0].strip()

                        if directive == "disallow" and value and value != "/":
                            disallowed_paths.append(value)
                            if SENSITIVE_ROBOT_REGEX.search(value):
                                sensitive_matches.append(value)

                # Deduplicate
                disallowed_paths = sorted(set(disallowed_paths))

                if sensitive_matches:
                    unique_sens = sorted(set(sensitive_matches))
                    findings.append(
                        WebFinding(
                            category="Information Disclosure",
                            title="Sensitive Paths Disclosed in robots.txt",
                            severity=RiskSeverity.LOW,
                            endpoint=robots_url,
                            description=(
                                f"The target robots.txt file discloses {len(unique_sens)} potentially "
                                "sensitive administrative or internal paths: "
                                f"{', '.join(unique_sens[:5])}{'...' if len(unique_sens) > 5 else ''}."
                            ),
                            evidence="\n".join(f"Disallow: {p}" for p in unique_sens[:10]),
                            remediation=(
                                "Do not rely on robots.txt for access control. Restrict sensitive and "
                                "administrative endpoints with proper authentication and authorization."
                            ),
                            owasp_tag="A01:2021-Broken Access Control",
                            cwe_id="CWE-200",
                        )
                    )

            finally:
                if local_client:
                    await c.aclose()

        except Exception as e:
            logger.debug(f"Could not retrieve robots.txt from {robots_url}: {e}")

        return disallowed_paths, findings
