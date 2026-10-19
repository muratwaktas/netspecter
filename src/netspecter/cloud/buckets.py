"""
NetSpecter Cloud Storage Bucket Enumerator & Auditor.
Discovers and tests candidate Amazon S3, Google Cloud Storage, and Azure Blob
storage buckets derived from target domains and organization names.
"""

from __future__ import annotations

import asyncio
import logging
import re

import httpx

from netspecter.cloud.models import (
    BucketFinding,
    BucketStatus,
    CloudFinding,
    CloudFindingType,
    CloudProvider,
)
from netspecter.core.models import RiskSeverity

logger = logging.getLogger("netspecter.cloud.buckets")

BUCKET_SUFFIXES = [
    "",
    "-static",
    "-assets",
    "-media",
    "-public",
    "-backup",
    "-backups",
    "-dev",
    "-staging",
    "-prod",
    "-data",
    "-files",
    "-storage",
    "-logs",
    "-app",
]


class CloudBucketAuditor:
    """Audits public cloud storage bucket permissions across AWS, GCP, and Azure."""

    def __init__(self, concurrency: int = 10, timeout: float = 6.0) -> None:
        self.concurrency = concurrency
        self.timeout = timeout

    @staticmethod
    def generate_candidate_names(target: str) -> list[str]:
        """
        Generate bucket name permutations based on target domain or company name.

        Example:
            example.com -> ['example', 'example-com', 'example-static', 'example-backup', ...]
        """
        clean = re.sub(r"^https?://", "", target).split("/")[0].split(":")[0].lower()
        clean = re.sub(r"^www\.", "", clean)
        parts = clean.split(".")
        base_name = parts[0] if parts else clean

        candidates: set[str] = set()

        # Add pure base name and hyphenated domain
        candidates.add(base_name)
        if len(parts) > 1:
            candidates.add(clean.replace(".", "-"))
            candidates.add(clean)

        for suffix in BUCKET_SUFFIXES:
            if suffix:
                candidates.add(f"{base_name}{suffix}")
                if len(parts) > 1:
                    candidates.add(f"{parts[0]}-{parts[1]}{suffix}")

        # Validate S3 bucket naming restrictions (3 to 63 chars, lowercase alphanumeric, dot, hyphen)
        valid_candidates = [
            c
            for c in candidates
            if 3 <= len(c) <= 63 and re.match(r"^[a-z0-9][a-z0-9.-]*[a-z0-9]$", c)
        ]
        return sorted(valid_candidates)

    async def _probe_s3_bucket(
        self, client: httpx.AsyncClient, name: str, semaphore: asyncio.Semaphore
    ) -> BucketFinding | None:
        """Probe AWS S3 bucket endpoint."""
        url = f"https://{name}.s3.amazonaws.com"
        async with semaphore:
            try:
                resp = await client.get(url, follow_redirects=True)
                if resp.status_code == 200:
                    text = resp.text
                    if "ListBucketResult" in text:
                        keys_count = text.count("<Key>")
                        return BucketFinding(
                            name=name,
                            provider=CloudProvider.AWS,
                            url=url,
                            status=BucketStatus.OPEN_LISTABLE,
                            is_public=True,
                            details=f"Publicly listable bucket containing {keys_count}+ objects.",
                        )
                elif resp.status_code == 403:
                    return BucketFinding(
                        name=name,
                        provider=CloudProvider.AWS,
                        url=url,
                        status=BucketStatus.PROTECTED_FORBIDDEN,
                        is_public=False,
                        details="Bucket exists but anonymous listing is blocked (AccessDenied).",
                    )
            except Exception as e:
                logger.debug("S3 probe error on %s: %s", url, e)
        return None

    async def _probe_gcs_bucket(
        self, client: httpx.AsyncClient, name: str, semaphore: asyncio.Semaphore
    ) -> BucketFinding | None:
        """Probe Google Cloud Storage endpoint."""
        url = f"https://storage.googleapis.com/{name}"
        async with semaphore:
            try:
                resp = await client.get(url, follow_redirects=True)
                if resp.status_code == 200:
                    text = resp.text
                    if "ListBucketResult" in text or "<Key>" in text:
                        keys_count = text.count("<Key>")
                        return BucketFinding(
                            name=name,
                            provider=CloudProvider.GCP,
                            url=url,
                            status=BucketStatus.OPEN_LISTABLE,
                            is_public=True,
                            details=f"Publicly listable GCS bucket with {keys_count}+ objects.",
                        )
                elif resp.status_code == 403:
                    return BucketFinding(
                        name=name,
                        provider=CloudProvider.GCP,
                        url=url,
                        status=BucketStatus.PROTECTED_FORBIDDEN,
                        is_public=False,
                        details="GCS bucket exists with AccessDenied.",
                    )
            except Exception as e:
                logger.debug("GCS probe error on %s: %s", url, e)
        return None

    async def _probe_azure_bucket(
        self, client: httpx.AsyncClient, name: str, semaphore: asyncio.Semaphore
    ) -> BucketFinding | None:
        """Probe Azure Blob container endpoint."""
        url = f"https://{name}.blob.core.windows.net/?comp=list"
        async with semaphore:
            try:
                resp = await client.get(url, follow_redirects=True)
                if resp.status_code == 200 and "EnumerationResults" in resp.text:
                    return BucketFinding(
                        name=name,
                        provider=CloudProvider.AZURE,
                        url=url,
                        status=BucketStatus.OPEN_LISTABLE,
                        is_public=True,
                        details="Publicly listable Azure Blob Storage container.",
                    )
                elif resp.status_code == 403:
                    return BucketFinding(
                        name=name,
                        provider=CloudProvider.AZURE,
                        url=url,
                        status=BucketStatus.PROTECTED_FORBIDDEN,
                        is_public=False,
                        details="Azure container exists with 403 Forbidden.",
                    )
            except Exception as e:
                logger.debug("Azure probe error on %s: %s", url, e)
        return None

    async def audit(
        self,
        target: str,
        client: httpx.AsyncClient,
    ) -> tuple[list[BucketFinding], list[CloudFinding]]:
        """
        Audit candidate bucket permutations for the target.

        Returns:
            tuple[list[BucketFinding], list[CloudFinding]]: Discovered bucket states and corresponding security alerts.
        """
        candidates = self.generate_candidate_names(target)
        semaphore = asyncio.Semaphore(self.concurrency)

        tasks = []
        for name in candidates:
            tasks.append(self._probe_s3_bucket(client, name, semaphore))
            tasks.append(self._probe_gcs_bucket(client, name, semaphore))
            tasks.append(self._probe_azure_bucket(client, name, semaphore))

        results = await asyncio.gather(*tasks, return_exceptions=True)

        bucket_findings: list[BucketFinding] = []
        security_findings: list[CloudFinding] = []

        for r in results:
            if isinstance(r, BucketFinding):
                bucket_findings.append(r)
                if r.is_public:
                    security_findings.append(
                        CloudFinding(
                            finding_type=CloudFindingType.PUBLIC_STORAGE_BUCKET,
                            provider=r.provider,
                            title=f"Publicly Listable {r.provider.value} Storage: {r.name}",
                            severity=RiskSeverity.CRITICAL,
                            target_asset=r.url,
                            description=(
                                f"The cloud storage bucket '{r.name}' hosted on {r.provider.value} allows unauthenticated "
                                "anonymous directory listing. Threat actors can download proprietary files, source code, and database backups."
                            ),
                            evidence=f"Status: {r.status.value} | URL: {r.url} | {r.details}",
                            remediation="Enable S3 Block Public Access (BPA), GCP Uniform Bucket-Level Access, or restrict public container ACLs.",
                            cwe_id="CWE-200",
                        )
                    )

        return bucket_findings, security_findings
