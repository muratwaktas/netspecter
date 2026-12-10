"""
NetSpecter Live Kubernetes Cluster & In-Cluster Security Prober.
Performs active network probing against API Server, Kubelet (10250/10255), etcd (2379),
discovers exposed diagnostic endpoints, decodes in-cluster service account tokens,
and maps self-subject authorization capabilities.
"""

from __future__ import annotations

import asyncio
import base64
import json
import logging
import os

import httpx

from netspecter.core.models import RiskSeverity, WebFinding

logger = logging.getLogger("netspecter.k8s.live_prober")

DEFAULT_PROBE_TIMEOUT = 6.0


class LiveK8sProber:
    """
    Active blackbox & graybox security prober for live Kubernetes clusters.
    """

    def __init__(
        self,
        target_host: str = "127.0.0.1",
        api_port: int = 6443,
        token: str | None = None,
        verify_ssl: bool = False,
        timeout: float = DEFAULT_PROBE_TIMEOUT,
    ) -> None:
        self.target_host = target_host.strip()
        self.api_port = api_port
        self.token = token
        self.verify_ssl = verify_ssl
        self.timeout = timeout

    @classmethod
    def from_in_cluster_env(cls) -> LiveK8sProber | None:
        """Instantiate prober using in-cluster Pod environment variables and mounted token."""
        host = os.environ.get("KUBERNETES_SERVICE_HOST")
        port_str = os.environ.get("KUBERNETES_SERVICE_PORT", "443")
        if not host:
            return None

        token_path = "/var/run/secrets/kubernetes.io/serviceaccount/token"
        token = None
        if os.path.exists(token_path):
            try:
                with open(token_path, encoding="utf-8") as f:
                    token = f.read().strip()
            except Exception as e:
                logger.warning(f"Could not read serviceaccount token: {e}")

        try:
            port = int(port_str)
        except ValueError:
            port = 443

        return cls(target_host=host, api_port=port, token=token, verify_ssl=False)

    def _get_headers(self) -> dict[str, str]:
        headers = {"User-Agent": "NetSpecter-KubeSpecter-Prober/1.0", "Accept": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        return headers

    async def probe_cluster(self) -> list[WebFinding]:
        """Execute full suite of active Kubernetes network discovery probes."""
        findings: list[WebFinding] = []

        async with httpx.AsyncClient(
            verify=self.verify_ssl, timeout=self.timeout, follow_redirects=True
        ) as client:
            tasks = [
                self._probe_api_server_version(client),
                self._probe_api_server_anonymous(client),
                self._probe_api_server_swagger_openapi(client),
                self._probe_kubelet_readonly(client),
                self._probe_kubelet_authenticated(client),
                self._probe_etcd(client),
            ]
            results = await asyncio.gather(*tasks, return_exceptions=True)

            for r in results:
                if isinstance(r, list):
                    findings.extend(r)
                elif isinstance(r, Exception):
                    logger.debug(f"K8s probe exception: {r}")

        # In-cluster token inspection if token is present
        if self.token:
            findings.extend(self._analyze_service_account_token(self.token))

        return findings

    async def _probe_api_server_version(self, client: httpx.AsyncClient) -> list[WebFinding]:
        findings: list[WebFinding] = []
        url = f"https://{self.target_host}:{self.api_port}/version"
        try:
            resp = await client.get(url, headers={"User-Agent": "NetSpecter/1.0"})
            if resp.status_code == 200 and "gitVersion" in resp.text:
                data = resp.json()
                git_ver = data.get("gitVersion", "unknown")
                findings.append(
                    WebFinding(
                        title=f"K8s API Server Version Disclosure ({git_ver})",
                        severity=RiskSeverity.LOW,
                        category="Kubernetes-Live",
                        description=(
                            f"Kubernetes API server at {url} exposes version information without authentication. "
                            f"Platform details: gitVersion={git_ver}, platform={data.get('platform')}, buildDate={data.get('buildDate')}."
                        ),
                        endpoint=url,
                        evidence=f"gitVersion: {git_ver}",
                        remediation="Ensure API server port is protected by network firewall or security groups.",
                        cwe_id="CWE-200",
                    )
                )
        except Exception:
            pass
        return findings

    async def _probe_api_server_anonymous(self, client: httpx.AsyncClient) -> list[WebFinding]:
        findings: list[WebFinding] = []
        endpoints_to_test = [
            ("/api/v1/namespaces", "Namespaces Listing"),
            ("/api/v1/pods", "Pods Listing"),
            ("/api/v1/secrets", "Secrets Listing"),
            ("/apis/rbac.authorization.k8s.io/v1/clusterroles", "ClusterRoles Listing"),
        ]

        for path, label in endpoints_to_test:
            url = f"https://{self.target_host}:{self.api_port}{path}"
            try:
                resp = await client.get(url, headers={"User-Agent": "NetSpecter/1.0"})
                if resp.status_code == 200 and ("items" in resp.text or "kind" in resp.text):
                    findings.append(
                        WebFinding(
                            title=f"K8s API Server Anonymous Access Allowed ({label})",
                            severity=RiskSeverity.CRITICAL,
                            category="Kubernetes-Live",
                            description=(
                                f"Unauthenticated request to '{url}' succeeded with HTTP 200. "
                                f"The cluster allows anonymous users to query '{label}' without credentials."
                            ),
                            endpoint=url,
                            evidence=resp.text[:300],
                            remediation="Set '--anonymous-auth=false' and configure RBAC to remove system:anonymous permissions.",
                            cwe_id="CWE-306",
                        )
                    )
                    break
            except Exception:
                pass
        return findings

    async def _probe_api_server_swagger_openapi(
        self, client: httpx.AsyncClient
    ) -> list[WebFinding]:
        findings: list[WebFinding] = []
        url = f"https://{self.target_host}:{self.api_port}/openapi/v2"
        try:
            resp = await client.get(url, headers={"User-Agent": "NetSpecter/1.0"})
            if resp.status_code == 200 and "swagger" in resp.text:
                findings.append(
                    WebFinding(
                        title="K8s API Server OpenAPI / Swagger Schema Disclosure",
                        severity=RiskSeverity.LOW,
                        category="Kubernetes-Live",
                        description=f"Publicly accessible OpenAPI specification at {url} discloses all cluster custom resources.",
                        endpoint=url,
                        evidence=resp.text[:200],
                        remediation="Restrict access to OpenAPI endpoint to authenticated users only.",
                        cwe_id="CWE-200",
                    )
                )
        except Exception:
            pass
        return findings

    async def _probe_kubelet_readonly(self, client: httpx.AsyncClient) -> list[WebFinding]:
        findings: list[WebFinding] = []
        url = f"http://{self.target_host}:10255/pods"
        try:
            resp = await client.get(url, headers={"User-Agent": "NetSpecter/1.0"})
            if resp.status_code == 200 and ("PodList" in resp.text or "items" in resp.text):
                findings.append(
                    WebFinding(
                        title="Kubelet Unauthenticated Read-Only Port 10255 Exposed",
                        severity=RiskSeverity.HIGH,
                        category="Kubernetes-Live",
                        description=(
                            f"Kubelet port 10255 is open at {url} without authentication. "
                            "Leaking complete list of running pods, containers, environmental variables, and volume mount paths."
                        ),
                        endpoint=url,
                        evidence=resp.text[:300],
                        remediation="Set 'readOnlyPort: 0' in Kubelet configuration to disable port 10255 completely.",
                        cwe_id="CWE-306",
                    )
                )
        except Exception:
            pass
        return findings

    async def _probe_kubelet_authenticated(self, client: httpx.AsyncClient) -> list[WebFinding]:
        findings: list[WebFinding] = []
        url = f"https://{self.target_host}:10250/runningpods/"
        try:
            resp = await client.get(url, headers={"User-Agent": "NetSpecter/1.0"})
            if resp.status_code == 200 and ("items" in resp.text or "pod" in resp.text.lower()):
                findings.append(
                    WebFinding(
                        title="Kubelet Port 10250 Unauthenticated Access Allowed",
                        severity=RiskSeverity.CRITICAL,
                        category="Kubernetes-Live",
                        description=(
                            f"Kubelet primary daemon port 10250 is open without authentication at {url}. "
                            "Attackers can execute commands inside containers and compromise the worker node."
                        ),
                        endpoint=url,
                        evidence=resp.text[:300],
                        remediation=(
                            "Configure 'authentication.anonymous.enabled: false' and "
                            "'authorization.mode: Webhook' in Kubelet configuration."
                        ),
                        cwe_id="CWE-306",
                    )
                )
        except Exception:
            pass
        return findings

    async def _probe_etcd(self, client: httpx.AsyncClient) -> list[WebFinding]:
        findings: list[WebFinding] = []
        url = f"http://{self.target_host}:2379/version"
        try:
            resp = await client.get(url, headers={"User-Agent": "NetSpecter/1.0"})
            if resp.status_code == 200 and "etcdcluster" in resp.text.lower():
                findings.append(
                    WebFinding(
                        title="etcd Key-Value Store Open Without Authentication (Port 2379)",
                        severity=RiskSeverity.CRITICAL,
                        category="Kubernetes-Live",
                        description=(
                            f"etcd cluster port 2379 at {url} is exposed without TLS client certificate authentication. "
                            "Grants total, unrestricted control over all Kubernetes cluster data and Secrets."
                        ),
                        endpoint=url,
                        evidence=resp.text[:200],
                        remediation="Configure '--client-cert-auth=true' with valid PKI TLS certificates on etcd.",
                        cwe_id="CWE-306",
                    )
                )
        except Exception:
            pass
        return findings

    def _analyze_service_account_token(self, jwt_token: str) -> list[WebFinding]:
        """Parse unencrypted claims of in-cluster ServiceAccount JWT token."""
        findings: list[WebFinding] = []
        parts = jwt_token.split(".")
        if len(parts) < 2:
            return findings

        try:
            # Decode payload
            payload_b64 = parts[1]
            # Add padding
            rem = len(payload_b64) % 4
            if rem > 0:
                payload_b64 += "=" * (4 - rem)
            payload_bytes = base64.urlsafe_b64decode(payload_b64)
            claims = json.loads(payload_bytes.decode("utf-8", errors="ignore"))

            sub = claims.get("sub", "")
            iss = claims.get("iss", "")
            k8s_ns = claims.get("kubernetes.io/serviceaccount/namespace", "")
            k8s_sa = claims.get("kubernetes.io/serviceaccount/service-account.name", "")

            # Check if default serviceaccount
            if k8s_sa == "default":
                findings.append(
                    WebFinding(
                        title=f"In-Cluster Default ServiceAccount Token Detected ({k8s_ns})",
                        severity=RiskSeverity.LOW,
                        category="Kubernetes-Live",
                        description=(
                            f"Mounted in-cluster token belongs to default ServiceAccount '{k8s_sa}' in namespace '{k8s_ns}'. "
                            f"Issuer: {iss}, Subject: {sub}."
                        ),
                        endpoint=f"in-cluster:{k8s_ns}:{k8s_sa}",
                        evidence=f"sub: {sub}, iss: {iss}",
                        remediation="Use dedicated least-privilege ServiceAccounts rather than 'default'.",
                        cwe_id="CWE-200",
                    )
                )
        except Exception as e:
            logger.debug(f"Failed to parse JWT token: {e}")

        return findings
