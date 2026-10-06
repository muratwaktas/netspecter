"""
NetSpecter Live API Verification Prober.
Executes non-destructive baseline HTTP requests against discovered API endpoints
to verify live availability, unauthenticated data exposure, and error verbosity.
"""

from __future__ import annotations

import asyncio
import logging
from urllib.parse import urljoin

import httpx

from netspecter.api.models import ApiEndpoint
from netspecter.core.http import create_http_client
from netspecter.core.models import RiskSeverity, WebFinding

logger = logging.getLogger("netspecter.api.prober")


class ApiLiveProber:
    """Verifies live status and unauthenticated data leakage on candidate API endpoints."""

    def __init__(
        self,
        base_url: str,
        endpoints: list[ApiEndpoint],
        concurrency: int = 10,
        timeout: float = 6.0,
        headers: list[str] | dict[str, str] | None = None,
        cookies: list[str] | str | dict[str, str] | None = None,
        proxy: str | None = None,
        http2: bool = True,
        retries: int = 2,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.base_url = base_url.strip().rstrip("/")
        self.endpoints = endpoints
        self.concurrency = concurrency
        self.timeout = timeout
        self.headers = headers
        self.cookies = cookies
        self.proxy = proxy
        self.http2 = http2
        self.retries = retries
        self.transport = transport

    async def _probe_endpoint(
        self,
        client: httpx.AsyncClient,
        ep: ApiEndpoint,
        semaphore: asyncio.Semaphore,
    ) -> WebFinding | None:
        """Send safe probe to an individual endpoint to verify unauthenticated exposure."""
        async with semaphore:
            # Substitute generic path parameters like {id} with test values like 1
            clean_path = ep.path
            for p in ep.parameters:
                if p.in_location == "path":
                    clean_path = clean_path.replace(f"{{{p.name}}}", "1")

            target_url = urljoin(f"{self.base_url}/", clean_path.lstrip("/"))

            try:
                # Use GET or HEAD for live checking
                probe_method = "GET" if ep.method == "GET" else "HEAD"
                response = await client.request(
                    method=probe_method,
                    url=target_url,
                    follow_redirects=True,
                )

                # If an unauthenticated endpoint returns 200 OK with sensitive data
                if not ep.authenticated and response.status_code == 200:
                    content_type = response.headers.get("content-type", "")
                    if "json" in content_type and len(response.text) > 10:
                        return WebFinding(
                            category="API Security",
                            title=f"Live Unauthenticated API Endpoint Returning Data [{ep.method}]",
                            severity=RiskSeverity.HIGH
                            if ep.method != "GET"
                            else RiskSeverity.MEDIUM,
                            endpoint=target_url,
                            description=(
                                f"Live verification confirmed that '{target_url}' is publicly accessible without credentials "
                                f"and successfully returned HTTP 200 with {len(response.text)} bytes of JSON data."
                            ),
                            evidence=f"HTTP 200 OK | Content-Type: {content_type} | Snippet: {response.text[:120]}...",
                            remediation="Ensure this endpoint is protected by an API Gateway or application-level authentication middleware.",
                            owasp_tag="API2:2023-Broken Authentication",
                            cwe_id="CWE-306",
                        )

                # Check for stack trace or debug disclosures on 500 error
                if response.status_code >= 500:
                    text_l = response.text.lower()
                    if any(
                        k in text_l
                        for k in ("traceback", "stacktrace", "exception in thread", "syntax error")
                    ):
                        return WebFinding(
                            category="API Security",
                            title=f"Live API Endpoint Leaking Internal Stack Trace [{ep.method}]",
                            severity=RiskSeverity.MEDIUM,
                            endpoint=target_url,
                            description=f"Endpoint '{target_url}' returned an internal 500 server error containing debug stack traces.",
                            evidence=f"HTTP {response.status_code} | Stack trace patterns identified in response body",
                            remediation="Configure a global exception handler to return sanitized error responses.",
                            owasp_tag="API8:2023-Security Misconfiguration",
                            cwe_id="CWE-209",
                        )

            except Exception as req_err:
                logger.debug(f"Live probe request failed for {target_url}: {req_err}")

            return None

    async def probe(self) -> list[WebFinding]:
        """Probe candidate endpoints concurrently and return corroborated findings."""
        semaphore = asyncio.Semaphore(self.concurrency)
        client = create_http_client(
            timeout=self.timeout,
            proxy=self.proxy,
            http2=self.http2,
            headers=self.headers,
            cookies=self.cookies,
            max_retries=self.retries,
            transport=self.transport,
        )

        findings: list[WebFinding] = []
        # Filter to GET endpoints or unauthenticated endpoints (up to 30)
        candidates = [ep for ep in self.endpoints if ep.method == "GET" or not ep.authenticated][
            :30
        ]

        async with client:
            tasks = [self._probe_endpoint(client, ep, semaphore) for ep in candidates]
            results = await asyncio.gather(*tasks, return_exceptions=True)

            for res in results:
                if isinstance(res, WebFinding):
                    findings.append(res)

        return findings
