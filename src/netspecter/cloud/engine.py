"""
NetSpecter Asynchronous Cloud, Container & Identity Security Audit Engine.
Orchestrates multi-cloud storage bucket reconnaissance, container orchestrator
port audits, IMDS SSRF evaluations, and JWT cryptographic integrity assessments.
"""

from __future__ import annotations

import logging
import time

import httpx

from netspecter.cloud.buckets import CloudBucketAuditor
from netspecter.cloud.containers import ContainerMicroserviceAuditor
from netspecter.cloud.devops import DevOpsAuditor
from netspecter.cloud.imds import CloudMetadataAuditor
from netspecter.cloud.jwt import JwtSecurityAuditor
from netspecter.cloud.models import BucketFinding, CloudAuditReport, CloudFinding
from netspecter.cloud.serverless import ServerlessAuditor

logger = logging.getLogger("netspecter.cloud.engine")


class AsyncCloudAuditor:
    """Enterprise-grade cloud infrastructure and container security audit engine."""

    def __init__(
        self,
        bucket_auditor: CloudBucketAuditor | None = None,
        container_auditor: ContainerMicroserviceAuditor | None = None,
        devops_auditor: DevOpsAuditor | None = None,
        serverless_auditor: ServerlessAuditor | None = None,
        jwt_auditor: JwtSecurityAuditor | None = None,
        imds_auditor: CloudMetadataAuditor | None = None,
    ) -> None:
        self.bucket_auditor = bucket_auditor or CloudBucketAuditor()
        self.container_auditor = container_auditor or ContainerMicroserviceAuditor()
        self.devops_auditor = devops_auditor or DevOpsAuditor()
        self.serverless_auditor = serverless_auditor or ServerlessAuditor()
        self.jwt_auditor = jwt_auditor or JwtSecurityAuditor()
        self.imds_auditor = imds_auditor or CloudMetadataAuditor()

    async def audit(
        self,
        target: str,
        client: httpx.AsyncClient | None = None,
        jwt_tokens: list[str] | None = None,
        check_buckets: bool = True,
        check_containers: bool = True,
        check_devops: bool = True,
        check_serverless: bool = True,
        check_imds: bool = True,
    ) -> CloudAuditReport:
        """
        Execute comprehensive cloud, container, and token security audit against target.

        Args:
            target: Domain name, hostname, or full URL (e.g. 'example.com' or 'https://api.example.com/v1').
            client: Optional preconfigured httpx.AsyncClient (e.g., NetSpecter HTTP/2 client).
            jwt_tokens: Optional list of explicit JWT tokens to audit cryptographically.
            check_buckets: Whether to generate and probe candidate cloud storage buckets.
            check_containers: Whether to scan container orchestrator and daemon ports.
            check_devops: Whether to scan exposed DevOps, CI/CD, metrics, and admin portals.
            check_serverless: Whether to scan candidate AWS Lambda, Cloud Run, and Azure function endpoints.
            check_imds: Whether to analyze URL query parameters for IMDS SSRF reflection.

        Returns:
            CloudAuditReport containing all discovered findings, public buckets, and metrics.
        """
        start_time = time.perf_counter()
        public_buckets: list[BucketFinding] = []
        all_bucket_findings: list[BucketFinding] = []
        bucket_cloud_findings: list[CloudFinding] = []
        container_findings: list[CloudFinding] = []
        devops_findings: list[CloudFinding] = []
        serverless_findings: list[CloudFinding] = []
        imds_findings: list[CloudFinding] = []
        jwt_findings: list[CloudFinding] = []

        local_client: httpx.AsyncClient | None = None
        if client is None:
            local_client = httpx.AsyncClient(
                verify=False,
                timeout=httpx.Timeout(6.0, connect=3.0),
                headers={"User-Agent": "NetSpecter-Cloud-Auditor/1.0"},
            )
            active_client = local_client
        else:
            active_client = client

        probed_buckets_count = 0
        try:
            # 1. Cloud Storage Bucket Auditing
            if check_buckets:
                logger.info("Auditing cloud storage bucket permutations for '%s'...", target)
                probed_buckets_count = len(self.bucket_auditor.generate_candidate_names(target))
                all_bucket_findings, bucket_cloud_findings = await self.bucket_auditor.audit(
                    target, active_client
                )
                public_buckets = [b for b in all_bucket_findings if b.is_public]

            # 2. Container & Kubernetes Orchestrator Auditing
            if check_containers:
                logger.info("Probing container daemon endpoints on '%s'...", target)
                container_findings = await self.container_auditor.audit(target, active_client)

            # 3. DevOps, CI/CD, & Control Plane Auditing
            if check_devops:
                logger.info("Probing DevOps, CI/CD, and control plane portals on '%s'...", target)
                devops_findings = await self.devops_auditor.audit(target, active_client)

            # 4. Serverless & Cloud Function Auditing
            if check_serverless:
                logger.info("Auditing serverless and cloud function URLs for '%s'...", target)
                serverless_findings = await self.serverless_auditor.audit(target, active_client)

            # 5. IMDS Metadata SSRF Vector Auditing
            if check_imds and ("?" in target or "=" in target):
                logger.info("Probing IMDS SSRF parameters on '%s'...", target)
                imds_findings = await self.imds_auditor.audit_ssrf_parameters(target, active_client)

            # 6. JWT Cryptographic Integrity Auditing
            if jwt_tokens:
                for idx, token in enumerate(jwt_tokens, start=1):
                    jwt_findings.extend(
                        self.jwt_auditor.audit_token(token, asset_name=f"JWT Token #{idx}")
                    )

        finally:
            if local_client is not None:
                await local_client.aclose()

        elapsed = time.perf_counter() - start_time
        all_findings = [
            *bucket_cloud_findings,
            *container_findings,
            *devops_findings,
            *serverless_findings,
            *imds_findings,
            *jwt_findings,
        ]

        return CloudAuditReport(
            target=target,
            probed_buckets_count=probed_buckets_count,
            public_buckets=public_buckets,
            container_findings=container_findings,
            devops_findings=devops_findings,
            serverless_findings=serverless_findings,
            imds_findings=imds_findings,
            jwt_findings=jwt_findings,
            all_findings=all_findings,
            duration_seconds=round(elapsed, 2),
        )
