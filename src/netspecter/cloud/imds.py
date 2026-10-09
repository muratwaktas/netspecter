"""
NetSpecter Cloud Metadata Service (IMDS) & SSRF Auditor.
Audits for dangerous exposures of AWS EC2 IMDSv1/v2, GCP Compute Engine, Azure VM,
and DigitalOcean metadata endpoints via reverse proxies, SSRF vectors, or credential leaks.
"""

from __future__ import annotations

import logging
import re
from typing import Any
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

import httpx

from netspecter.cloud.models import CloudFinding, CloudFindingType, CloudProvider
from netspecter.core.models import RiskSeverity

logger = logging.getLogger("netspecter.cloud.imds")

# Well-known Cloud Metadata Service (IMDS) endpoints and identification signatures
IMDS_VECTORS: list[dict[str, Any]] = [
    {
        "provider": CloudProvider.AWS,
        "name": "AWS IMDSv1 Instance Metadata",
        "url": "http://169.254.169.254/latest/meta-data/",
        "signatures": ["ami-id", "instance-id", "local-ipv4", "iam/"],
        "severity": RiskSeverity.CRITICAL,
        "desc": "AWS IMDSv1 metadata accessible without session token. Enables SSRF-based exfiltration of IAM instance credentials.",
        "remediation": "Enforce IMDSv2 strictly by setting HttpTokens=required in EC2 instance metadata options.",
    },
    {
        "provider": CloudProvider.AWS,
        "name": "AWS EC2 IAM Security Credentials Leak",
        "url": "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
        "signatures": ["AccessKeyId", "SecretAccessKey", "Token", "Expiration"],
        "severity": RiskSeverity.CRITICAL,
        "desc": "AWS IAM temporary role credentials disclosed. Threat actor can assume cloud role and pivot into AWS infrastructure.",
        "remediation": "Mandate IMDSv2 and restrict IAM role permissions according to principle of least privilege.",
    },
    {
        "provider": CloudProvider.GCP,
        "name": "GCP Compute Engine Metadata",
        "url": "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token",
        "headers": {"Metadata-Flavor": "Google"},
        "signatures": ["access_token", "token_type", "expires_in"],
        "severity": RiskSeverity.CRITICAL,
        "desc": "GCP service account access token exposed. Grants direct programmatic access to GCP projects and APIs.",
        "remediation": "Ensure reverse proxies strip Metadata-Flavor headers and do not forward requests to internal cloud endpoints.",
    },
    {
        "provider": CloudProvider.AZURE,
        "name": "Azure Instance Metadata Service (IMDS)",
        "url": "http://169.254.169.254/metadata/instance?api-version=2021-02-01",
        "headers": {"Metadata": "true"},
        "signatures": ["compute", "vmId", "subscriptionId", "resourceGroupName"],
        "severity": RiskSeverity.HIGH,
        "desc": "Azure VM instance metadata exposed, revealing subscription IDs, resource groups, and network architecture.",
        "remediation": "Enforce Azure outbound Network Security Group rules to block access to 169.254.169.254 where not required.",
    },
    {
        "provider": CloudProvider.GENERIC,
        "name": "DigitalOcean Droplet Metadata",
        "url": "http://169.254.169.254/metadata/v1.json",
        "signatures": ["droplet_id", "hostname", "vendor_data"],
        "severity": RiskSeverity.HIGH,
        "desc": "DigitalOcean droplet metadata JSON exposed, disclosing server configurations and userdata scripts.",
        "remediation": "Disable droplet metadata access or filter internal routing via iptables / ufw.",
    },
]

# Sensitive IMDS token or cloud key signatures in text
LEAK_SIGNATURES = [
    (
        re.compile(r'"AccessKeyId"\s*:\s*"ASIA[A-Z0-9]{16}"'),
        CloudProvider.AWS,
        "AWS Temporary Role Credentials (ASIA Key)",
    ),
    (
        re.compile(r'"AccessKeyId"\s*:\s*"AKIA[A-Z0-9]{16}"'),
        CloudProvider.AWS,
        "AWS Permanent Access Key (AKIA Key)",
    ),
    (re.compile(r'"computeMetadata/v1/'), CloudProvider.GCP, "GCP Metadata Service URL Reference"),
    (
        re.compile(r'"service-accounts/default/token"'),
        CloudProvider.GCP,
        "GCP Service Account Token Path",
    ),
    (
        re.compile(r'"vmId"\s*:\s*"[a-f0-9-]{36}"', re.IGNORECASE),
        CloudProvider.AZURE,
        "Azure Virtual Machine ID Disclosure",
    ),
]


class CloudMetadataAuditor:
    """Audits cloud applications for IMDS SSRF vulnerabilities and leaked instance tokens."""

    def __init__(self, timeout: float = 4.0) -> None:
        self.timeout = timeout

    def audit_response_content(self, url: str, response_text: str) -> list[CloudFinding]:
        """
        Scan HTTP response bodies or error logs for leaked cloud metadata contents and keys.
        """
        findings: list[CloudFinding] = []
        if not response_text:
            return findings

        for pattern, provider, title in LEAK_SIGNATURES:
            match = pattern.search(response_text)
            if match:
                snippet = match.group(0)[:80]
                findings.append(
                    CloudFinding(
                        finding_type=CloudFindingType.IMDS_METADATA_EXPOSURE,
                        provider=provider,
                        title=f"Leaked Cloud Metadata Credential: {title}",
                        severity=RiskSeverity.CRITICAL,
                        target_asset=url,
                        description=(
                            f"The HTTP response contains cloud instance metadata or IAM credential signatures ({title}). "
                            "This commonly occurs when an internal SSRF vulnerability or misconfigured proxy dumps metadata."
                        ),
                        evidence=f"Matched: {snippet} in response from {url}",
                        remediation="Block access to 169.254.169.254 on internal firewalls and enforce IMDSv2 / header checks.",
                        cwe_id="CWE-918",
                    )
                )

        return findings

    async def audit_ssrf_parameters(
        self,
        endpoint_url: str,
        client: httpx.AsyncClient,
    ) -> list[CloudFinding]:
        """
        If the target endpoint contains URL-like parameters (e.g., url=, dest=, redirect=, fetch=),
        probe for IMDS SSRF reflection vectors.
        """
        findings: list[CloudFinding] = []
        parsed = urlparse(endpoint_url)
        params = parse_qs(parsed.query)

        if not params:
            return findings

        url_param_names = [
            p
            for p in params
            if any(
                k in p.lower()
                for k in ("url", "dest", "uri", "target", "fetch", "link", "redirect", "proxy")
            )
        ]
        if not url_param_names:
            return findings

        for param_name in url_param_names:
            for vector in IMDS_VECTORS:
                test_params = dict(params)
                test_params[param_name] = [vector["url"]]
                new_query = urlencode(test_params, doseq=True)
                test_url = urlunparse(parsed._replace(query=new_query))

                try:
                    custom_headers = vector.get("headers", {})
                    resp = await client.get(
                        test_url,
                        headers=custom_headers,
                        follow_redirects=True,
                    )
                    # Check if response reflects vector signatures
                    if resp.status_code == 200 and any(
                        sig in resp.text for sig in vector["signatures"]
                    ):
                        findings.append(
                            CloudFinding(
                                finding_type=CloudFindingType.IMDS_METADATA_EXPOSURE,
                                provider=vector["provider"],
                                title=f"SSRF to {vector['name']} via parameter '{param_name}'",
                                severity=vector["severity"],
                                target_asset=test_url,
                                description=(
                                    f"The endpoint parameter '{param_name}' is vulnerable to Server-Side Request Forgery (SSRF) "
                                    f"leading to direct exfiltration of {vector['provider'].value} metadata service endpoints."
                                ),
                                evidence=f"Injected IMDS URL: {vector['url']} | Response matched: {vector['signatures'][0]}",
                                remediation=vector["remediation"],
                                cwe_id="CWE-918",
                            )
                        )
                        # Avoid duplicate findings for this parameter
                        break
                except Exception as e:
                    logger.debug("IMDS probe failed on %s: %s", test_url, e)

        return findings
