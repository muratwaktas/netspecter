"""
NetSpecter Serverless & Cloud Function Security Auditor.
Discovers and tests AWS Lambda Function URLs, Google Cloud Run services,
and Azure Functions endpoints for unauthenticated invocation, missing auth, and CORS flaws.
"""

from __future__ import annotations

import asyncio
import logging
import re

import httpx

from netspecter.cloud.models import CloudFinding, CloudFindingType, CloudProvider
from netspecter.core.models import RiskSeverity

logger = logging.getLogger("netspecter.cloud.serverless")

# Standard AWS regions commonly used for Lambda Function URLs
AWS_REGIONS = [
    "us-east-1",
    "us-east-2",
    "us-west-2",
    "eu-west-1",
    "eu-central-1",
    "ap-southeast-1",
]

# Common sub-service candidate prefixes
SERVERLESS_PREFIXES = [
    "",
    "api",
    "webhook",
    "auth",
    "billing",
    "payment",
    "notifications",
    "worker",
    "cron",
    "export",
]


class ServerlessAuditor:
    """Asynchronous scanner for exposed and unauthenticated serverless microservices."""

    def __init__(self, concurrency: int = 15, timeout: float = 5.0) -> None:
        self.concurrency = concurrency
        self.timeout = timeout

    @staticmethod
    def generate_candidate_names(target: str) -> list[str]:
        """Derive normalized target identifiers for serverless endpoint discovery."""
        clean = re.sub(r"^https?://", "", target).split("/")[0].split(":")[0].lower()
        parts = clean.split(".")

        candidates: set[str] = set()
        base_names: set[str] = set()

        if len(parts) >= 2:
            # e.g. api.fintech-app.com -> domain_label: fintech-app
            domain_label = parts[-2]
            base_names.add(domain_label)
            if parts[0] != domain_label and parts[0] not in (
                "www",
                "com",
                "org",
                "net",
                "io",
                "co",
            ):
                base_names.add(parts[0])
            candidates.add(clean.replace(".", "-"))
        elif parts:
            base_names.add(parts[0])

        for base in base_names:
            candidates.add(base)
            for prefix in SERVERLESS_PREFIXES:
                if prefix:
                    candidates.add(f"{prefix}-{base}")
                    candidates.add(f"{base}-{prefix}")

        return sorted(c for c in candidates if 3 <= len(c) <= 63)

    async def audit(
        self,
        target: str,
        client: httpx.AsyncClient | None = None,
        custom_candidates: list[str] | None = None,
    ) -> list[CloudFinding]:
        """
        Probe for candidate serverless and cloud function endpoints across AWS, GCP, and Azure.

        Args:
            target: Target domain or identifier (e.g. 'acme-corp.com').
            client: Optional httpx.AsyncClient.
            custom_candidates: Optional list of explicit function identifiers to probe.

        Returns:
            List of discovered CloudFinding objects.
        """
        candidates = custom_candidates or self.generate_candidate_names(target)
        findings: list[CloudFinding] = []
        semaphore = asyncio.Semaphore(self.concurrency)

        owns_client = client is None
        http_client = client or httpx.AsyncClient(
            verify=False,
            timeout=httpx.Timeout(self.timeout, connect=2.5),
            headers={"User-Agent": "NetSpecter-Serverless-Auditor/1.0"},
            follow_redirects=True,
        )

        async def probe_azure_function(cand: str) -> CloudFinding | None:
            url = f"https://{cand}.azurewebsites.net"
            async with semaphore:
                try:
                    resp = await http_client.get(f"{url}/api/health")
                    if resp.status_code == 200:
                        return CloudFinding(
                            finding_type=CloudFindingType.SERVERLESS_FUNCTION_MISCONFIG,
                            provider=CloudProvider.AZURE,
                            title=f"Unauthenticated Azure Function Endpoint ({cand})",
                            severity=RiskSeverity.HIGH,
                            target_asset=f"{url}/api/health",
                            description="Azure Function HTTP trigger responds without requiring function-level or admin key (authLevel: anonymous).",
                            evidence=f"HTTP {resp.status_code} Response Body: {resp.text[:200]}",
                            remediation="Set authLevel='function' or 'admin' in function.json and enforce Azure AD JWT validation.",
                            cwe_id="CWE-306",
                        )

                    # Also probe for SCM / Kudu deployment portal
                    scm_url = f"https://{cand}.scm.azurewebsites.net"
                    scm_resp = await http_client.get(f"{scm_url}/api/version")
                    if scm_resp.status_code == 200 and "version" in scm_resp.text:
                        return CloudFinding(
                            finding_type=CloudFindingType.SERVERLESS_FUNCTION_MISCONFIG,
                            provider=CloudProvider.AZURE,
                            title=f"Exposed Azure App Service SCM / Kudu Console ({cand})",
                            severity=RiskSeverity.CRITICAL,
                            target_asset=scm_url,
                            description="Azure SCM / Kudu continuous deployment engine exposed publicly. May allow unauthorized source code extraction and deployment tampering.",
                            evidence=f"HTTP {scm_resp.status_code} Body: {scm_resp.text[:200]}",
                            remediation="Restrict SCM access via Azure Access Restrictions IP filtering or Private Endpoints.",
                            cwe_id="CWE-200",
                        )
                except Exception as exc:
                    logger.debug("Azure serverless probe error for %s: %s", url, exc)
            return None

        async def probe_gcp_cloud_run(cand: str) -> CloudFinding | None:
            # GCP Cloud Run candidate
            url = f"https://{cand}.a.run.app"
            async with semaphore:
                try:
                    resp = await http_client.get(url)
                    # If it's a 200 OK or 404 from the service itself (not Cloud Run unauth barrier), it's public!
                    # Cloud Run unauthorized returns 403 Forbidden with specific header or body
                    if resp.status_code == 200 and "Your Cloud Run service is running" in resp.text:
                        return CloudFinding(
                            finding_type=CloudFindingType.SERVERLESS_FUNCTION_MISCONFIG,
                            provider=CloudProvider.GCP,
                            title=f"Public Unauthenticated Cloud Run Service ({cand})",
                            severity=RiskSeverity.MEDIUM,
                            target_asset=url,
                            description="Google Cloud Run microservice deployed with default landing page and unauthenticated invocation (allUsers role).",
                            evidence=f"HTTP {resp.status_code} Body: {resp.text[:200]}",
                            remediation="Remove 'allUsers' role from Cloud Run Invoker IAM policy and require Cloud IAM authentication.",
                            cwe_id="CWE-284",
                        )
                except Exception as exc:
                    logger.debug("GCP Cloud Run probe error for %s: %s", url, exc)
            return None

        async def probe_aws_lambda_url(cand: str) -> CloudFinding | None:
            # Probe common AWS lambda function URL formats
            for region in AWS_REGIONS[:3]:  # prioritize primary regions
                url = f"https://{cand}.lambda-url.{region}.on.aws"
                async with semaphore:
                    try:
                        resp = await http_client.get(url)
                        if resp.status_code in (200, 400, 405) and "Forbidden" not in resp.text:
                            # 200/400 means Function URL accepted unauthenticated request!
                            cors_header = resp.headers.get("access-control-allow-origin", "")
                            is_cors_wildcard = cors_header == "*"

                            desc = (
                                "AWS Lambda Function URL configured with AuthType=NONE, permitting unauthenticated invocation "
                                "from any public internet client."
                            )
                            if is_cors_wildcard:
                                desc += " CORS policy allows wildcard origins (*)."

                            return CloudFinding(
                                finding_type=CloudFindingType.SERVERLESS_FUNCTION_MISCONFIG,
                                provider=CloudProvider.AWS,
                                title=f"Unauthenticated AWS Lambda Function URL ({cand})",
                                severity=RiskSeverity.HIGH,
                                target_asset=url,
                                description=desc,
                                evidence=f"HTTP {resp.status_code} Body: {resp.text[:200]} | CORS: {cors_header}",
                                remediation="Switch Lambda Function URL AuthType to AWS_IAM or enforce authorizer token validation.",
                                cwe_id="CWE-306",
                            )
                    except Exception as exc:
                        logger.debug("AWS Lambda URL probe error for %s: %s", url, exc)
            return None

        tasks = []
        for c in candidates[:15]:  # Bound candidate count for high speed
            tasks.append(probe_azure_function(c))
            tasks.append(probe_gcp_cloud_run(c))
            tasks.append(probe_aws_lambda_url(c))

        try:
            results = await asyncio.gather(*tasks, return_exceptions=True)
            for res in results:
                if isinstance(res, CloudFinding):
                    findings.append(res)
        finally:
            if owns_client:
                await http_client.aclose()

        return findings
