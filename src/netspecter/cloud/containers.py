"""
NetSpecter Container & Kubernetes Microservice Auditor.
Audits target hosts for exposed, unauthenticated Docker daemons, Kubernetes API servers,
Kubelet diagnostic endpoints, and etcd key-value stores.
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any

import httpx

from netspecter.cloud.models import CloudFinding, CloudFindingType, CloudProvider
from netspecter.core.models import RiskSeverity

logger = logging.getLogger("netspecter.cloud.containers")

CONTAINER_ENDPOINTS = [
    # 1. Docker Engine Daemon API
    {
        "provider": CloudProvider.DOCKER,
        "name": "Docker Daemon REST API",
        "port": 2375,
        "scheme": "http",
        "path": "/v1.24/version",
        "match_key": "ApiVersion",
        "severity": RiskSeverity.CRITICAL,
        "desc": "Unauthenticated Docker daemon exposed over HTTP port 2375. Allows arbitrary container deployment and complete host root takeover.",
        "remediation": "Disable TCP binding or enforce TLS mutual authentication (--tlsverify) on Docker daemon.",
    },
    {
        "provider": CloudProvider.DOCKER,
        "name": "Docker Daemon Containers Endpoint",
        "port": 2375,
        "scheme": "http",
        "path": "/v1.24/containers/json",
        "match_key": "Image",
        "severity": RiskSeverity.CRITICAL,
        "desc": "Publicly accessible Docker containers listing endpoint disclosing running images and network ports.",
        "remediation": "Restrict Docker TCP socket access using firewall rules and bind only to localhost.",
    },
    # 2. Kubernetes Control Plane API
    {
        "provider": CloudProvider.KUBERNETES,
        "name": "Kubernetes API Server Version Disclosure",
        "port": 6443,
        "scheme": "https",
        "path": "/version",
        "match_key": "gitVersion",
        "severity": RiskSeverity.HIGH,
        "desc": "Kubernetes API server port 6443 accessible anonymously, leaking cluster git version and platform architecture.",
        "remediation": "Restrict API server access using cloud network security groups (NSGs) or VPC firewalls.",
    },
    # 3. Kubelet Read-Only API
    {
        "provider": CloudProvider.KUBERNETES,
        "name": "Kubelet Read-Only API Pods Endpoint",
        "port": 10255,
        "scheme": "http",
        "path": "/pods",
        "match_key": "items",
        "severity": RiskSeverity.CRITICAL,
        "desc": "Unauthenticated Kubelet Read-Only API port 10255 exposed, leaking running pod manifests and environment variables.",
        "remediation": "Disable the read-only port by setting --read-only-port=0 in kubelet configuration.",
    },
    # 4. Kubelet Authenticated API (Anonymous Authentication Enabled)
    {
        "provider": CloudProvider.KUBERNETES,
        "name": "Kubelet Anonymous Pod Listing",
        "port": 10250,
        "scheme": "https",
        "path": "/runningpods/",
        "match_key": "items",
        "severity": RiskSeverity.CRITICAL,
        "desc": "Kubelet port 10250 allows anonymous requests. Allows remote code execution inside running cluster containers via exec API.",
        "remediation": "Set --anonymous-auth=false and enforce webhook authentication on Kubelet.",
    },
    # 5. etcd Key-Value Store
    {
        "provider": CloudProvider.KUBERNETES,
        "name": "etcd Key-Value Database",
        "port": 2379,
        "scheme": "http",
        "path": "/version",
        "match_key": "etcdserver",
        "severity": RiskSeverity.CRITICAL,
        "desc": "Unauthenticated etcd key-value store port 2379 exposed. Contains plaintext cluster tokens, TLS keys, and secrets.",
        "remediation": "Configure client certificate authentication and firewall access strictly to Kubernetes control plane nodes.",
    },
]


class ContainerMicroserviceAuditor:
    """Probes candidate container and orchestrator endpoints for dangerous unauthenticated exposures."""

    def __init__(self, concurrency: int = 6, timeout: float = 4.0) -> None:
        self.concurrency = concurrency
        self.timeout = timeout

    async def _probe_endpoint(
        self,
        client: httpx.AsyncClient,
        host: str,
        spec: dict[str, Any],
        semaphore: asyncio.Semaphore,
    ) -> CloudFinding | None:
        """Probe an individual container API port and path."""
        port = spec["port"]
        scheme = spec["scheme"]
        path = spec["path"]
        target_url = f"{scheme}://{host}:{port}{path}"

        async with semaphore:
            try:
                resp = await client.get(target_url, follow_redirects=True)
                if resp.status_code == 200 and spec["match_key"] in resp.text:
                    evidence_snippet = resp.text[:120].strip()
                    return CloudFinding(
                        finding_type=CloudFindingType.EXPOSED_CONTAINER_API,
                        provider=spec["provider"],
                        title=f"Exposed {spec['name']} on Port {port}",
                        severity=spec["severity"],
                        target_asset=target_url,
                        description=spec["desc"],
                        evidence=f"HTTP 200 OK | Snippet: {evidence_snippet}...",
                        remediation=spec["remediation"],
                        cwe_id="CWE-306",
                    )
            except Exception as e:
                logger.debug("Container probe error on %s: %s", target_url, e)
        return None

    async def audit(self, host: str, client: httpx.AsyncClient) -> list[CloudFinding]:
        """Audit host against all container infrastructure signatures."""
        clean_host = host.split("//")[-1].split("/")[0].split(":")[0]
        semaphore = asyncio.Semaphore(self.concurrency)

        tasks = [
            self._probe_endpoint(client, clean_host, spec, semaphore)
            for spec in CONTAINER_ENDPOINTS
        ]
        results = await asyncio.gather(*tasks, return_exceptions=True)

        findings: list[CloudFinding] = []
        for r in results:
            if isinstance(r, CloudFinding):
                findings.append(r)
        return findings
