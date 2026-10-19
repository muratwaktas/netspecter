"""
NetSpecter DevOps & Cloud Control Plane Auditor.
Identifies exposed and unauthenticated DevOps, CI/CD, orchestration,
metrics, and microservice administrative portals across cloud perimeter hosts.
"""

from __future__ import annotations

import asyncio
import logging
import re
from typing import Any

import httpx

from netspecter.cloud.models import CloudFinding, CloudFindingType, CloudProvider
from netspecter.core.models import RiskSeverity

logger = logging.getLogger("netspecter.cloud.devops")

# Definitions of high-risk DevOps and control plane services
DEVOPS_PROBES: list[dict[str, Any]] = [
    # 1. HashiCorp Consul
    {
        "provider": CloudProvider.HASHICORP,
        "name": "HashiCorp Consul API (KV & Leader Disclosure)",
        "ports": [8500],
        "scheme": "http",
        "path": "/v1/status/leader",
        "match_type": "json_or_text",
        "match_condition": lambda resp: (
            resp.status_code == 200 and ":" in resp.text and '"' in resp.text
        ),
        "severity": RiskSeverity.CRITICAL,
        "cwe_id": "CWE-306",
        "desc": "HashiCorp Consul agent HTTP API exposed without authentication on port 8500. Allows cluster leader reconnaissance and unauthenticated KV store dumping.",
        "remediation": "Enable Consul ACL system with default_policy='deny' and restrict agent API binding to internal private loopback interfaces.",
    },
    # 2. HashiCorp Vault
    {
        "provider": CloudProvider.HASHICORP,
        "name": "HashiCorp Vault Public Health & Status API",
        "ports": [8200],
        "scheme": "http",
        "path": "/v1/sys/health",
        "match_type": "json",
        "match_condition": lambda resp: (
            resp.status_code in (200, 429, 472, 473, 501, 503)
            and "initialized" in resp.text
            and "sealed" in resp.text
        ),
        "severity": RiskSeverity.HIGH,
        "cwe_id": "CWE-200",
        "desc": "HashiCorp Vault cluster health endpoint reachable publicly on port 8200, disclosing cluster initialization status, version, and server name.",
        "remediation": "Place Vault behind an internal load balancer or firewall; restrict port 8200 to authorized application VPC subnets.",
    },
    # 3. HashiCorp Nomad
    {
        "provider": CloudProvider.HASHICORP,
        "name": "HashiCorp Nomad Workload Scheduler API",
        "ports": [4646],
        "scheme": "http",
        "path": "/v1/status/leader",
        "match_type": "json_or_text",
        "match_condition": lambda resp: (
            resp.status_code == 200 and ":" in resp.text and len(resp.text) < 100
        ),
        "severity": RiskSeverity.CRITICAL,
        "cwe_id": "CWE-306",
        "desc": "HashiCorp Nomad job scheduler API accessible anonymously on port 4646. Threat actors can submit malicious batch jobs and gain arbitrary remote execution.",
        "remediation": "Enable mTLS authentication and Nomad ACLs; bind HTTP listener to private network interfaces.",
    },
    # 4. ArgoCD GitOps
    {
        "provider": CloudProvider.ARGOCD,
        "name": "ArgoCD GitOps Server API",
        "ports": [80, 443, 8080],
        "scheme": "auto",
        "path": "/api/version",
        "match_type": "json",
        "match_condition": lambda resp: (
            resp.status_code == 200 and "gitVersion" in resp.text and "version" in resp.text
        ),
        "severity": RiskSeverity.HIGH,
        "cwe_id": "CWE-200",
        "desc": "ArgoCD GitOps management server API accessible without authentication. Leaks server version and cluster deployment architecture.",
        "remediation": "Enforce strict single sign-on (SSO) authentication and disable anonymous access in ArgoCD configuration.",
    },
    # 5. Jenkins Automation Server
    {
        "provider": CloudProvider.JENKINS,
        "name": "Jenkins Automation Server Script Console (RCE)",
        "ports": [8080, 8443],
        "scheme": "http",
        "path": "/script",
        "match_type": "text",
        "match_condition": lambda resp: (
            resp.status_code == 200
            and "Script Console" in resp.text
            and "Groovy script" in resp.text
        ),
        "severity": RiskSeverity.CRITICAL,
        "cwe_id": "CWE-306",
        "desc": "Unauthenticated Jenkins Groovy Script Console exposed on port 8080. Allows instantaneous root/SYSTEM Remote Code Execution via arbitrary script execution.",
        "remediation": "Configure Matrix-based security in Jenkins immediately and disable anonymous execution or script access.",
    },
    {
        "provider": CloudProvider.JENKINS,
        "name": "Jenkins Anonymous API Job Enumeration",
        "ports": [8080, 8443],
        "scheme": "http",
        "path": "/api/json",
        "match_type": "json",
        "match_condition": lambda resp: (
            resp.status_code == 200 and '"jobs"' in resp.text and '"primaryView"' in resp.text
        ),
        "severity": RiskSeverity.HIGH,
        "cwe_id": "CWE-200",
        "desc": "Jenkins REST API allows anonymous enumeration of all configured build jobs, deployment artifacts, and repository links.",
        "remediation": "Enable 'Prevent anonymous read access' in Jenkins Global Security settings.",
    },
    # 6. SonarQube Code Quality Gateway
    {
        "provider": CloudProvider.SONARQUBE,
        "name": "SonarQube System Health & Status API",
        "ports": [9000],
        "scheme": "http",
        "path": "/api/system/status",
        "match_type": "json",
        "match_condition": lambda resp: (
            resp.status_code == 200 and '"status"' in resp.text and '"version"' in resp.text
        ),
        "severity": RiskSeverity.MEDIUM,
        "cwe_id": "CWE-200",
        "desc": "SonarQube code quality gateway status API accessible anonymously on port 9000, revealing backend service health and version.",
        "remediation": "Set sonar.forceAuthentication=true in sonar.properties and restrict port 9000 using firewall rules.",
    },
    # 7. Portainer Docker UI
    {
        "provider": CloudProvider.DOCKER,
        "name": "Portainer Container Management API",
        "ports": [9000, 9443],
        "scheme": "http",
        "path": "/api/status",
        "match_type": "json",
        "match_condition": lambda resp: (
            resp.status_code == 200 and '"Version"' in resp.text and "Portainer" in resp.text
        ),
        "severity": RiskSeverity.HIGH,
        "cwe_id": "CWE-200",
        "desc": "Portainer Docker management portal API reachable on port 9000/9443 without perimeter authentication.",
        "remediation": "Require authentication via corporate identity provider (SSO) and place Portainer behind a VPN or bastion.",
    },
    # 8. RabbitMQ Management Console
    {
        "provider": CloudProvider.GENERIC,
        "name": "RabbitMQ Management Overview API",
        "ports": [15672],
        "scheme": "http",
        "path": "/api/overview",
        "match_type": "json",
        "match_condition": lambda resp: (
            resp.status_code == 200
            and '"rabbitmq_version"' in resp.text
            and '"cluster_name"' in resp.text
        ),
        "severity": RiskSeverity.HIGH,
        "cwe_id": "CWE-200",
        "desc": "RabbitMQ message broker management dashboard exposed anonymously, disclosing message queue statistics and cluster topologies.",
        "remediation": "Disable anonymous access, delete default guest account, and bind RabbitMQ management plugin to 127.0.0.1.",
    },
    # 9. Prometheus Monitoring Server
    {
        "provider": CloudProvider.PROMETHEUS,
        "name": "Prometheus Metrics Engine & Target Topology",
        "ports": [9090],
        "scheme": "http",
        "path": "/api/v1/targets",
        "match_type": "json",
        "match_condition": lambda resp: (
            resp.status_code == 200
            and '"activeTargets"' in resp.text
            and '"status":"success"' in resp.text
        ),
        "severity": RiskSeverity.HIGH,
        "cwe_id": "CWE-200",
        "desc": "Prometheus metric scraping endpoint exposed on port 9090. Discloses complete internal infrastructure topology, private IPs, and microservice labels.",
        "remediation": "Enforce HTTP basic authentication or reverse proxy authentication on Prometheus web port.",
    },
    # 10. Grafana Observability Portal
    {
        "provider": CloudProvider.PROMETHEUS,
        "name": "Grafana Public Health API & Dashboard Endpoint",
        "ports": [3000],
        "scheme": "http",
        "path": "/api/health",
        "match_type": "json",
        "match_condition": lambda resp: (
            resp.status_code == 200 and '"database":"ok"' in resp.text and '"version"' in resp.text
        ),
        "severity": RiskSeverity.MEDIUM,
        "cwe_id": "CWE-200",
        "desc": "Grafana observability instance web port 3000 reachable publicly, disclosing exact build commit and database status.",
        "remediation": "Restrict port 3000 access via firewall and disable anonymous viewer access in grafana.ini.",
    },
    # 11. Spring Boot Actuator Environment & RCE
    {
        "provider": CloudProvider.SPRING_BOOT,
        "name": "Spring Boot Actuator Environment Leak (/actuator/env)",
        "ports": [80, 443, 8080, 8081],
        "scheme": "auto",
        "path": "/actuator/env",
        "match_type": "json",
        "match_condition": lambda resp: (
            resp.status_code == 200
            and '"propertySources"' in resp.text
            and '"activeProfiles"' in resp.text
        ),
        "severity": RiskSeverity.CRITICAL,
        "cwe_id": "CWE-200",
        "desc": "Spring Boot Actuator /env endpoint accessible without authentication. Leaks environment variables, database credentials, and cloud API keys.",
        "remediation": "Exclude sensitive endpoints in application.properties: management.endpoints.web.exposure.include=health,info.",
    },
    {
        "provider": CloudProvider.SPRING_BOOT,
        "name": "Spring Boot Actuator Gateway Route Injection (/actuator/gateway/routes)",
        "ports": [80, 443, 8080],
        "scheme": "auto",
        "path": "/actuator/gateway/routes",
        "match_type": "json",
        "match_condition": lambda resp: (
            resp.status_code == 200 and '"route_id"' in resp.text and '"predicates"' in resp.text
        ),
        "severity": RiskSeverity.CRITICAL,
        "cwe_id": "CWE-94",
        "desc": "Spring Cloud Gateway dynamic actuator routes exposed. Potentially vulnerable to SpEL Remote Code Execution (CVE-2022-22947).",
        "remediation": "Disable management.endpoint.gateway.enabled=false or protect actuator routes behind authenticated Spring Security filters.",
    },
    # 12. Apache Airflow Data Orchestrator
    {
        "provider": CloudProvider.GENERIC,
        "name": "Apache Airflow Health & Service API",
        "ports": [8080],
        "scheme": "http",
        "path": "/health",
        "match_type": "json",
        "match_condition": lambda resp: (
            resp.status_code == 200 and '"metadatabase"' in resp.text and '"scheduler"' in resp.text
        ),
        "severity": RiskSeverity.HIGH,
        "cwe_id": "CWE-200",
        "desc": "Apache Airflow scheduler health API exposed on port 8080, disclosing data pipeline and database engine status.",
        "remediation": "Enable Airflow webserver authentication (webserver_config.py) and restrict access to VPN or private subnet.",
    },
    # 13. MinIO S3 Object Storage Console
    {
        "provider": CloudProvider.GENERIC,
        "name": "MinIO Object Storage Health Endpoint",
        "ports": [9000, 9001],
        "scheme": "http",
        "path": "/minio/health/live",
        "match_type": "headers_or_text",
        "match_condition": lambda resp: (
            resp.status_code == 200
            and ("MinIO" in resp.headers.get("Server", "") or "minio" in resp.text.lower())
        ),
        "severity": RiskSeverity.HIGH,
        "cwe_id": "CWE-200",
        "desc": "MinIO enterprise S3-compatible object storage console exposed on port 9000/9001. Ensure default root credentials (minioadmin:minioadmin) are changed.",
        "remediation": "Configure custom MINIO_ROOT_USER and MINIO_ROOT_PASSWORD; place storage console behind TLS reverse proxy.",
    },
]


class DevOpsAuditor:
    """High-performance asynchronous auditor for exposed DevOps and Cloud Control Plane endpoints."""

    def __init__(self, concurrency: int = 15, timeout: float = 5.0) -> None:
        self.concurrency = concurrency
        self.timeout = timeout

    async def audit(
        self,
        target: str,
        client: httpx.AsyncClient | None = None,
    ) -> list[CloudFinding]:
        """
        Probe candidate host for exposed DevOps, CI/CD, metrics, and orchestrator interfaces.

        Args:
            target: Target domain or IP address (e.g. '192.168.1.50', 'ci.corp.local').
            client: Optional httpx.AsyncClient.

        Returns:
            List of discovered CloudFinding objects.
        """
        clean_host = re.sub(r"^https?://", "", target).split("/")[0].split(":")[0]

        findings: list[CloudFinding] = []
        semaphore = asyncio.Semaphore(self.concurrency)

        owns_client = client is None
        http_client = client or httpx.AsyncClient(
            verify=False,
            timeout=httpx.Timeout(self.timeout, connect=2.5),
            headers={"User-Agent": "NetSpecter-DevOps-Auditor/1.0"},
            follow_redirects=True,
        )

        async def probe_single(probe_def: dict[str, Any], port: int) -> CloudFinding | None:
            async with semaphore:
                scheme = probe_def["scheme"]
                if scheme == "auto":
                    scheme = "https" if port in (443, 8443, 9443) else "http"

                url = f"{scheme}://{clean_host}:{port}{probe_def['path']}"
                try:
                    resp = await http_client.get(url)
                    condition = probe_def["match_condition"]
                    if condition(resp):
                        snippet = resp.text[:300].strip().replace("\n", " ")
                        return CloudFinding(
                            finding_type=CloudFindingType.EXPOSED_DEVOPS_CONTROL_PLANE,
                            provider=probe_def["provider"],
                            title=probe_def["name"],
                            severity=probe_def["severity"],
                            target_asset=url,
                            description=probe_def["desc"],
                            evidence=f"HTTP {resp.status_code} Response Body Snippet: {snippet}",
                            remediation=probe_def["remediation"],
                            cwe_id=probe_def.get("cwe_id", "CWE-200"),
                        )
                except Exception as exc:
                    logger.debug("DevOps probe failed for %s: %s", url, exc)
                    return None
            return None

        tasks = []
        for p in DEVOPS_PROBES:
            for port in p["ports"]:
                tasks.append(probe_single(p, port))

        try:
            results = await asyncio.gather(*tasks, return_exceptions=True)
            for res in results:
                if isinstance(res, CloudFinding):
                    findings.append(res)
        finally:
            if owns_client:
                await http_client.aclose()

        return findings
