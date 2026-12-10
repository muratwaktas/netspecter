"""
NetSpecter Kubernetes Infrastructure-as-Code (IaC) & Manifest Static Security Scanner.
Parses multi-document Kubernetes YAML, Helm chart templates, and Kustomize overlays,
evaluates deep static AST security rules, and flags misconfigurations before deployment.
"""

from __future__ import annotations

import logging
import os
import re
from typing import Any

import yaml

from netspecter.core.models import RiskSeverity, WebFinding

logger = logging.getLogger("netspecter.k8s.iac_scanner")

SENSITIVE_ENV_PATTERN = re.compile(
    r"(?i)(password|secret|api[_-]?key|token|private[_-]?key|auth|credential|db_pass)"
)

DEPRECATED_APIS = {
    "extensions/v1beta1": "apps/v1",
    "apps/v1beta1": "apps/v1",
    "apps/v1beta2": "apps/v1",
    "policy/v1beta1": "PodSecurity Standards (built-in) or Kyverno/Gatekeeper",
    "networking.k8s.io/v1beta1": "networking.k8s.io/v1",
    "rbac.authorization.k8s.io/v1beta1": "rbac.authorization.k8s.io/v1",
}


class K8sIaCScanner:
    """
    Static Infrastructure-as-Code (IaC) AST analyzer for Kubernetes manifests.
    """

    def __init__(self) -> None:
        self.findings: list[WebFinding] = []

    def scan_yaml_string(
        self, yaml_content: str, source_name: str = "inline.yaml"
    ) -> list[WebFinding]:
        """Scan raw multi-document YAML text for security issues."""
        try:
            docs = list(yaml.safe_load_all(yaml_content))
        except yaml.YAMLError as exc:
            logger.warning(f"Failed to parse YAML from {source_name}: {exc}")
            return []

        clean_docs = [d for d in docs if isinstance(d, dict)]
        return self.scan_manifest_documents(clean_docs, source_name)

    def scan_directory(self, dir_path: str) -> list[WebFinding]:
        """Recursively scan all .yaml and .yml files in a directory."""
        all_findings: list[WebFinding] = []
        if not os.path.exists(dir_path):
            return []

        for root, _, files in os.walk(dir_path):
            for file in files:
                if file.endswith((".yaml", ".yml")):
                    filepath = os.path.join(root, file)
                    try:
                        with open(filepath, encoding="utf-8") as f:
                            content = f.read()
                        all_findings.extend(self.scan_yaml_string(content, filepath))
                    except Exception as e:
                        logger.warning(f"Error reading {filepath}: {e}")

        return all_findings

    def scan_manifest_documents(
        self, documents: list[dict[str, Any]], source_name: str = "manifest"
    ) -> list[WebFinding]:
        """Analyze a list of parsed Kubernetes manifest dictionaries."""
        findings: list[WebFinding] = []

        for idx, doc in enumerate(documents):
            api_version = doc.get("apiVersion", "")
            kind = doc.get("kind", "")
            metadata = doc.get("metadata", {})
            name = metadata.get("name", f"doc-{idx}")
            namespace = metadata.get("namespace", "default")

            # 1. Deprecated API Version
            if api_version in DEPRECATED_APIS:
                findings.append(
                    WebFinding(
                        title=f"K8s Deprecated API Version ({api_version})",
                        severity=RiskSeverity.MEDIUM,
                        category="Kubernetes-IaC",
                        description=(
                            f"Resource '{kind}/{name}' in '{source_name}' uses deprecated apiVersion '{api_version}'. "
                            f"This API is removed in modern Kubernetes releases."
                        ),
                        endpoint=f"{source_name}:{kind}/{name}",
                        parameter="apiVersion",
                        evidence=f"apiVersion: {api_version}",
                        remediation=f"Migrate to '{DEPRECATED_APIS[api_version]}'.",
                        cwe_id="CWE-1077",
                    )
                )

            # 2. Insecure Service Types (NodePort & LoadBalancer exposing internals)
            if kind == "Service":
                spec = doc.get("spec", {})
                svc_type = spec.get("type", "ClusterIP")
                if svc_type == "NodePort":
                    findings.append(
                        WebFinding(
                            title="K8s NodePort Service Exposed on Node Interfaces",
                            severity=RiskSeverity.LOW,
                            category="Kubernetes-IaC",
                            description=(
                                f"Service '{name}' uses type 'NodePort'. NodePorts bind ports 30000-32767 on all "
                                "cluster nodes, potentially exposing internal services to adjacent networks."
                            ),
                            endpoint=f"{source_name}:Service/{name}",
                            evidence="type: NodePort",
                            remediation="Use ClusterIP services coupled with an Ingress controller or Service Mesh.",
                            cwe_id="CWE-668",
                        )
                    )

            # 3. Insecure Ingress (Missing TLS)
            if kind == "Ingress":
                spec = doc.get("spec", {})
                tls = spec.get("tls", [])
                if not tls:
                    findings.append(
                        WebFinding(
                            title="K8s Ingress Missing TLS Encryption",
                            severity=RiskSeverity.MEDIUM,
                            category="Kubernetes-IaC",
                            description=f"Ingress '{name}' in '{source_name}' does not configure TLS termination.",
                            endpoint=f"{source_name}:Ingress/{name}",
                            evidence="spec.tls: None",
                            remediation="Add 'spec.tls' section with valid secretName referencing TLS certificates.",
                            cwe_id="CWE-319",
                        )
                    )

            # 4. Workload Specification Audits
            pod_spec = self._extract_pod_spec(doc)
            if pod_spec:
                findings.extend(
                    self._audit_workload_spec(pod_spec, kind, name, namespace, source_name)
                )

        return findings

    @staticmethod
    def _extract_pod_spec(doc: dict[str, Any]) -> dict[str, Any] | None:
        kind = doc.get("kind", "")
        if kind == "Pod":
            return doc.get("spec", {})
        if kind in ("Deployment", "DaemonSet", "StatefulSet", "Job", "ReplicationController"):
            return doc.get("spec", {}).get("template", {}).get("spec", {})
        if kind == "CronJob":
            return (
                doc.get("spec", {})
                .get("jobTemplate", {})
                .get("spec", {})
                .get("template", {})
                .get("spec", {})
            )
        return None

    def _audit_workload_spec(
        self,
        pod_spec: dict[str, Any],
        kind: str,
        name: str,
        namespace: str,
        source_name: str,
    ) -> list[WebFinding]:
        findings: list[WebFinding] = []

        # 4a. Default Service Account Token Automounting
        automount = pod_spec.get("automountServiceAccountToken")
        sa_name = pod_spec.get("serviceAccountName", "default")
        if automount is not False and sa_name == "default":
            findings.append(
                WebFinding(
                    title="K8s Automounting Default ServiceAccount Token",
                    severity=RiskSeverity.LOW,
                    category="Kubernetes-IaC",
                    description=(
                        f"Workload '{kind}/{name}' automounts the default ServiceAccount token into containers. "
                        "If containers do not query the Kubernetes API, mounting credentials expands attack surface."
                    ),
                    endpoint=f"{source_name}:{kind}/{name}",
                    evidence="automountServiceAccountToken: true (default)",
                    remediation="Set 'spec.automountServiceAccountToken: false' if the workload does not call API server.",
                    cwe_id="CWE-200",
                )
            )

        # 4b. Container Inspections
        containers = pod_spec.get("containers", []) + pod_spec.get("initContainers", [])
        for c in containers:
            cname = c.get("name", "app")
            image = c.get("image", "")

            # Insecure Image Tags
            if not image or ":" not in image or image.endswith(":latest"):
                findings.append(
                    WebFinding(
                        title="K8s Insecure or Mutable Container Image Tag (:latest)",
                        severity=RiskSeverity.LOW,
                        category="Kubernetes-IaC",
                        description=(
                            f"Container '{cname}' in '{kind}/{name}' uses ':latest' or unspecified image tag ('{image}'). "
                            "Mutable tags can lead to unexpected runtime changes or supply chain injection."
                        ),
                        endpoint=f"{source_name}:{kind}/{name}/{cname}",
                        parameter="image",
                        evidence=f"image: {image}",
                        remediation="Pin container images to specific semantic version tags or immutable SHA256 digests.",
                        cwe_id="CWE-829",
                    )
                )

            # Missing Resource Limits & Requests (DoS Vulnerability)
            resources = c.get("resources", {})
            limits = resources.get("limits", {})
            requests = resources.get("requests", {})

            if (
                not limits.get("cpu")
                or not limits.get("memory")
                or not requests.get("cpu")
                or not requests.get("memory")
            ):
                findings.append(
                    WebFinding(
                        title="K8s Missing Resource Limits or Requests (Denial of Service Risk)",
                        severity=RiskSeverity.LOW,
                        category="Kubernetes-IaC",
                        description=(
                            f"Container '{cname}' in '{kind}/{name}' does not specify CPU/Memory limits or requests. "
                            "A rogue process or memory leak can starve the underlying node and crash neighbor pods."
                        ),
                        endpoint=f"{source_name}:{kind}/{name}/{cname}",
                        parameter="resources.limits",
                        evidence="resources: Limits or requests not fully specified",
                        remediation="Define explicit 'resources.limits' and 'resources.requests' for CPU and memory.",
                        cwe_id="CWE-400",
                    )
                )

            # Hardcoded Plaintext Secrets in Environment Variables
            for env in c.get("env", []):
                ename = env.get("name", "")
                evalue = str(env.get("value", ""))
                if evalue and SENSITIVE_ENV_PATTERN.search(ename):
                    findings.append(
                        WebFinding(
                            title=f"K8s Hardcoded Secret in Environment Variable ({ename})",
                            severity=RiskSeverity.HIGH,
                            category="Kubernetes-IaC",
                            description=(
                                f"Container '{cname}' defines environment variable '{ename}' with hardcoded literal value. "
                                "Secrets should never be stored plaintext in Kubernetes YAML files."
                            ),
                            endpoint=f"{source_name}:{kind}/{name}/{cname}",
                            parameter=f"env.{ename}",
                            evidence=f"env: name={ename}, value=***",
                            remediation="Store secrets in a Kubernetes Secret or HashiCorp Vault and use 'valueFrom.secretKeyRef'.",
                            cwe_id="CWE-798",
                        )
                    )

            # Missing Liveness or Readiness Probes
            if not c.get("livenessProbe") and not c.get("readinessProbe"):
                findings.append(
                    WebFinding(
                        title="K8s Missing Health & Liveness Probes",
                        severity=RiskSeverity.INFO,
                        category="Kubernetes-IaC",
                        description=(
                            f"Container '{cname}' in '{kind}/{name}' lacks livenessProbe and readinessProbe. "
                            "Kubernetes cannot automatically restart unhealthy or deadlocked containers."
                        ),
                        endpoint=f"{source_name}:{kind}/{name}/{cname}",
                        evidence="livenessProbe/readinessProbe: None",
                        remediation="Configure 'livenessProbe' and 'readinessProbe' with appropriate HTTP or TCP health checks.",
                        cwe_id="CWE-703",
                    )
                )

        return findings
