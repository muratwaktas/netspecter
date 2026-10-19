"""Subdomain Takeover vulnerability detector for dangling cloud and SaaS DNS records."""

from __future__ import annotations

import asyncio
import logging

import dns.asyncresolver
import httpx

from netspecter.core.models import RiskSeverity
from netspecter.surface.models import TakeoverFinding, TakeoverFingerprint, TakeoverStatus

logger = logging.getLogger(__name__)

# Comprehensive database of cloud/SaaS provider fingerprints
TAKEOVER_SIGNATURES: list[TakeoverFingerprint] = [
    TakeoverFingerprint(
        service_name="GitHub Pages",
        name="GitHub Pages",
        cname_patterns=["github.io", "github.map.fastly.net"],
        cname_signatures=["github.io", "github.map.fastly.net"],
        response_fingerprints=[
            "There isn't a GitHub Pages site here",
            "For root URLs (like http://example.com/) you must provide an index.html file",
        ],
        expected_status_codes=[404],
        documentation_url="https://docs.github.com/pages/configuring-a-custom-domain-for-your-github-pages-site",
        severity=RiskSeverity.HIGH,
    ),
    TakeoverFingerprint(
        service_name="Amazon Web Services (S3 Bucket)",
        name="Amazon Web Services (S3 Bucket)",
        cname_patterns=[
            "s3.amazonaws.com",
            "s3-website",
            "s3.dualstack",
            "s3-1.amazonaws.com",
            "s3-website-us-east-1.amazonaws.com",
            "s3-website-eu-west-1.amazonaws.com",
        ],
        cname_signatures=[
            "s3.amazonaws.com",
            "s3-website",
            "s3.dualstack",
            "s3-1.amazonaws.com",
            "s3-website-us-east-1.amazonaws.com",
            "s3-website-eu-west-1.amazonaws.com",
        ],
        response_fingerprints=[
            "NoSuchBucket",
            "The specified bucket does not exist",
            "<Code>NoSuchBucket</Code>",
        ],
        expected_status_codes=[404],
        documentation_url="https://docs.aws.amazon.com/AmazonS3/latest/userguide/WebsiteHosting.html",
        severity=RiskSeverity.HIGH,
    ),
    TakeoverFingerprint(
        service_name="Heroku",
        name="Heroku",
        cname_patterns=["herokuapp.com", "herokucdn.com", "herokussl.com"],
        cname_signatures=["herokuapp.com", "herokucdn.com", "herokussl.com"],
        response_fingerprints=[
            "No such app",
            "<title>No such app</title>",
            "Heroku | No such app",
            "There's nothing here, yet.",
        ],
        expected_status_codes=[404, 502],
        documentation_url="https://devcenter.heroku.com/articles/custom-domains",
        severity=RiskSeverity.HIGH,
    ),
    TakeoverFingerprint(
        service_name="Microsoft Azure App Service",
        name="Microsoft Azure App Service",
        cname_patterns=["azurewebsites.net", "azureedge.net", "trafficmanager.net", "cloudapp.net"],
        cname_signatures=[
            "azurewebsites.net",
            "azureedge.net",
            "trafficmanager.net",
            "cloudapp.net",
        ],
        response_fingerprints=[
            "404 Web Site not found",
            "Custom domain error",
            "The resource you are looking for has been removed",
        ],
        expected_status_codes=[404],
        documentation_url="https://learn.microsoft.com/azure/app-service/app-service-web-tutorial-custom-domain",
        severity=RiskSeverity.HIGH,
    ),
    TakeoverFingerprint(
        service_name="Shopify",
        name="Shopify",
        cname_patterns=["myshopify.com", "shops.myshopify.com"],
        cname_signatures=["myshopify.com", "shops.myshopify.com"],
        response_fingerprints=[
            "Sorry, this shop is currently unavailable",
            "Only one step left!",
        ],
        expected_status_codes=[404],
        documentation_url="https://help.shopify.com/manual/domains",
        severity=RiskSeverity.MEDIUM,
    ),
    TakeoverFingerprint(
        service_name="Netlify",
        name="Netlify",
        cname_patterns=["netlify.app", "netlify.com"],
        cname_signatures=["netlify.app", "netlify.com"],
        response_fingerprints=[
            "Not Found - Request ID",
            "page not found - netlify",
        ],
        expected_status_codes=[404],
        documentation_url="https://docs.netlify.com/domains-https/custom-domains/",
        severity=RiskSeverity.HIGH,
    ),
    TakeoverFingerprint(
        service_name="Fastly CDN",
        name="Fastly CDN",
        cname_patterns=["fastly.net", "fastlylb.net"],
        cname_signatures=["fastly.net", "fastlylb.net"],
        response_fingerprints=[
            "Fastly error: unknown domain",
            "Please check that this domain has been added to a service",
        ],
        expected_status_codes=[404, 500],
        documentation_url="https://docs.fastly.com",
        severity=RiskSeverity.HIGH,
    ),
    TakeoverFingerprint(
        service_name="Surge.sh",
        name="Surge.sh",
        cname_patterns=["na-bootstrap1.surge.sh", "surge.sh"],
        cname_signatures=["na-bootstrap1.surge.sh", "surge.sh"],
        response_fingerprints=[
            "project not found",
            "Repository not found",
        ],
        expected_status_codes=[404],
        documentation_url="https://surge.sh/help/adding-a-custom-domain",
        severity=RiskSeverity.HIGH,
    ),
    TakeoverFingerprint(
        service_name="Ghost CMS",
        name="Ghost CMS",
        cname_patterns=["ghost.io"],
        cname_signatures=["ghost.io"],
        response_fingerprints=[
            "The thing you were looking for is gone",
            "Thing doesn't exist",
        ],
        expected_status_codes=[404],
        documentation_url="https://ghost.org/docs",
        severity=RiskSeverity.MEDIUM,
    ),
    TakeoverFingerprint(
        service_name="Zendesk",
        name="Zendesk",
        cname_patterns=["zendesk.com"],
        cname_signatures=["zendesk.com"],
        response_fingerprints=[
            "Help Center Closed",
            "this help center no longer exists",
        ],
        expected_status_codes=[404],
        documentation_url="https://support.zendesk.com",
        severity=RiskSeverity.LOW,
    ),
]


class SubdomainTakeoverDetector:
    """Detects dangling CNAME pointers to decommissioned SaaS/Cloud services."""

    def __init__(
        self,
        timeout: float = 6.0,
        custom_signatures: list[TakeoverFingerprint] | None = None,
    ) -> None:
        self.timeout = timeout
        self.resolver = dns.asyncresolver.Resolver()
        self.resolver.lifetime = timeout
        self.signatures = custom_signatures or TAKEOVER_SIGNATURES

    async def scan_domain(self, subdomain: str) -> TakeoverFinding:
        """Inspects DNS CNAME and HTTP responses for takeover fingerprints on a single domain."""
        clean_subdomain = subdomain.strip().lower()
        if "://" in clean_subdomain:
            clean_subdomain = clean_subdomain.split("://")[1].split("/")[0].split(":")[0]

        # 1. Resolve CNAME chain
        cname_target = await self._resolve_cname(clean_subdomain)
        if not cname_target:
            return TakeoverFinding(
                domain=clean_subdomain,
                subdomain=clean_subdomain,
                cname=None,
                cname_target=None,
                status=TakeoverStatus.SAFE,
                severity=RiskSeverity.INFO,
                confidence=1.0,
                evidence="No CNAME record configured for subdomain.",
            )

        # 2. Match CNAME with known cloud provider patterns
        matched_sig = self._match_cname_pattern(cname_target)
        if not matched_sig:
            return TakeoverFinding(
                domain=clean_subdomain,
                subdomain=clean_subdomain,
                cname=cname_target,
                cname_target=cname_target,
                status=TakeoverStatus.SAFE,
                severity=RiskSeverity.INFO,
                confidence=0.85,
                evidence=f"CNAME points to {cname_target}, which does not match known vulnerable service fingerprints.",
            )

        # 3. Probe HTTP/HTTPS endpoint for unclaimed resource signature
        evidence, status_code, body = await self._probe_http_signature(clean_subdomain)

        # 4. Determine vulnerability status
        for fp in matched_sig.response_fingerprints:
            if fp.lower() in body.lower():
                return TakeoverFinding(
                    subdomain=clean_subdomain,
                    domain=clean_subdomain,
                    cname=cname_target,
                    cname_target=cname_target,
                    service_name=matched_sig.service_name or matched_sig.name,
                    status=TakeoverStatus.VULNERABLE,
                    fingerprint=matched_sig,
                    matched_fingerprint=fp,
                    evidence=f"HTTP {status_code} response body matches signature '{fp}' from provider '{matched_sig.service_name or matched_sig.name}'",
                    severity=matched_sig.severity,
                    confidence=0.98,
                    remediation=f"Delete the dangling CNAME record '{clean_subdomain} -> {cname_target}' in DNS, or re-claim the workspace in {matched_sig.service_name or matched_sig.name}.",
                )

        # If CNAME clearly points to provider but returns error code without standard string
        if status_code in matched_sig.expected_status_codes and status_code != 200:
            return TakeoverFinding(
                subdomain=clean_subdomain,
                domain=clean_subdomain,
                cname=cname_target,
                cname_target=cname_target,
                service_name=matched_sig.service_name or matched_sig.name,
                status=TakeoverStatus.POTENTIAL,
                fingerprint=matched_sig,
                matched_fingerprint=f"Status Code {status_code}",
                evidence=f"CNAME points to {matched_sig.service_name or matched_sig.name} ({cname_target}) and returns HTTP {status_code}, but signature text was inconclusive.",
                severity=RiskSeverity.MEDIUM,
                confidence=0.60,
                remediation=f"Verify whether {clean_subdomain} is still properly claimed under your {matched_sig.service_name or matched_sig.name} account.",
            )

        return TakeoverFinding(
            domain=clean_subdomain,
            subdomain=clean_subdomain,
            cname=cname_target,
            cname_target=cname_target,
            service_name=matched_sig.service_name or matched_sig.name,
            fingerprint=matched_sig,
            status=TakeoverStatus.SAFE,
            severity=RiskSeverity.INFO,
            confidence=0.90,
            evidence=f"Target {clean_subdomain} responded without takeover error fingerprints.",
        )

    async def check_subdomain(self, subdomain: str) -> TakeoverFinding | None:
        """Checks a subdomain and returns a finding only if vulnerable or potential."""
        res = await self.scan_domain(subdomain)
        if res.status in (TakeoverStatus.VULNERABLE, TakeoverStatus.POTENTIAL):
            return res
        return None

    async def scan_domains(
        self, subdomains: list[str], concurrency: int = 15
    ) -> list[TakeoverFinding]:
        """Concurrently scans a list of subdomains for takeover opportunities."""
        semaphore = asyncio.Semaphore(concurrency)

        async def _bound_check(sub: str) -> TakeoverFinding:
            async with semaphore:
                try:
                    return await self.scan_domain(sub)
                except Exception as e:
                    logger.debug(f"Takeover scan error on {sub}: {e}")
                    return TakeoverFinding(
                        domain=sub,
                        subdomain=sub,
                        status=TakeoverStatus.UNKNOWN,
                        evidence=str(e),
                    )

        results = await asyncio.gather(*[_bound_check(sub) for sub in subdomains])
        return list(results)

    async def scan_batch(
        self, subdomains: list[str], concurrency: int = 15
    ) -> list[TakeoverFinding]:
        """Scans batch of subdomains and returns verified or potential findings."""
        findings = await self.scan_domains(subdomains, concurrency=concurrency)
        return [
            f for f in findings if f.status in (TakeoverStatus.VULNERABLE, TakeoverStatus.POTENTIAL)
        ]

    async def _resolve_cname(self, domain: str) -> str | None:
        """Asynchronously resolves the final CNAME target for a domain."""
        try:
            answers = await self.resolver.resolve(domain, "CNAME")
            for rdata in answers:
                target = getattr(rdata, "target", None)
                if target:
                    return str(target).rstrip(".").lower()
        except Exception:
            pass
        return None

    def _match_cname_pattern(self, cname_target: str) -> TakeoverFingerprint | None:
        """Finds if a CNAME destination matches any registered cloud signature."""
        target_lower = cname_target.lower()
        for sig in self.signatures:
            patterns = sig.cname_patterns or sig.cname_signatures
            for pattern in patterns:
                if pattern.lower() in target_lower:
                    return sig
        return None

    async def _probe_http_signature(self, host: str) -> tuple[str, int, str]:
        """Issues GET requests over HTTPS and HTTP to test response text."""
        headers = {
            "Host": host,
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) NetSpecter-Auditor/1.0",
        }
        for scheme in ["https", "http"]:
            url = f"{scheme}://{host}"
            try:
                async with httpx.AsyncClient(
                    timeout=self.timeout,
                    verify=False,
                    follow_redirects=False,
                    headers=headers,
                ) as client:
                    resp = await client.get(url)
                    return f"{scheme.upper()} {resp.status_code}", resp.status_code, resp.text
            except Exception:
                continue
        return "NO_HTTP_RESPONSE", 0, ""
