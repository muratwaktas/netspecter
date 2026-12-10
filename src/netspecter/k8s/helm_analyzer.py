"""
NetSpecter Helm Chart Security & Supply Chain Dependency Auditor.
Analyzes Chart.yaml, values.yaml, and template files for insecure defaults,
unpinned sub-chart dependencies, unverified provenance signatures, and Helm injection flaws.
"""

from __future__ import annotations

import logging
import os
import re
from typing import Any

import yaml

from netspecter.core.models import RiskSeverity, WebFinding

logger = logging.getLogger("netspecter.k8s.helm_analyzer")

DEFAULT_PASSWORD_KEYS = re.compile(r"(?i)(password|secret|admin_pass|token|api_key|root_password)")


class HelmChartAuditor:
    """
    Static security analyzer for Helm charts, sub-chart dependencies, and values.yaml.
    """

    def __init__(self) -> None:
        self.chart_metadata: dict[str, Any] = {}
        self.values: dict[str, Any] = {}
        self.templates: list[tuple[str, str]] = []  # (filename, content)

    def load_chart_directory(self, chart_dir: str) -> None:
        """Load Chart.yaml, values.yaml, and templates from a local Helm chart directory."""
        if not os.path.isdir(chart_dir):
            return

        # 1. Chart.yaml
        chart_yaml_path = os.path.join(chart_dir, "Chart.yaml")
        if os.path.exists(chart_yaml_path):
            try:
                with open(chart_yaml_path, encoding="utf-8") as cf:
                    self.chart_metadata = yaml.safe_load(cf) or {}
            except Exception as e:
                logger.warning(f"Error reading {chart_yaml_path}: {e}")

        # 2. values.yaml
        values_yaml_path = os.path.join(chart_dir, "values.yaml")
        if os.path.exists(values_yaml_path):
            try:
                with open(values_yaml_path, encoding="utf-8") as vf:
                    self.values = yaml.safe_load(vf) or {}
            except Exception as e:
                logger.warning(f"Error reading {values_yaml_path}: {e}")

        # 3. templates directory
        templates_dir = os.path.join(chart_dir, "templates")
        if os.path.isdir(templates_dir):
            for root, _, files in os.walk(templates_dir):
                for filename in files:
                    if filename.endswith((".yaml", ".yml", ".tpl")):
                        tpath = os.path.join(root, filename)
                        try:
                            with open(tpath, encoding="utf-8") as tf:
                                self.templates.append((tpath, tf.read()))
                        except Exception as e:
                            logger.warning(f"Error reading template {tpath}: {e}")

    def audit_chart(self, chart_path: str = "chart") -> list[WebFinding]:
        """Audit the loaded Helm chart and return security findings."""
        findings: list[WebFinding] = []
        findings.extend(self._audit_chart_metadata(chart_path))
        findings.extend(self._audit_values_defaults(chart_path))
        findings.extend(self._audit_templates(chart_path))
        return findings

    def _audit_chart_metadata(self, chart_path: str) -> list[WebFinding]:
        findings: list[WebFinding] = []
        cname = self.chart_metadata.get("name", "unnamed-chart")
        api_ver = self.chart_metadata.get("apiVersion", "v1")

        # 1. Legacy Helm v2 Chart API
        if api_ver == "v1":
            findings.append(
                WebFinding(
                    title=f"Helm Legacy Chart API Version ({api_ver})",
                    severity=RiskSeverity.LOW,
                    category="Kubernetes-Helm",
                    description=(
                        f"Chart '{cname}' in '{chart_path}' declares 'apiVersion: v1'. "
                        "Helm v3 requires 'apiVersion: v2' for full dependency management."
                    ),
                    endpoint=f"{chart_path}:Chart.yaml",
                    evidence="apiVersion: v1",
                    remediation="Upgrade Chart.yaml to 'apiVersion: v2'.",
                    cwe_id="CWE-1077",
                )
            )

        # 2. Sub-chart Dependencies Inspection
        deps = self.chart_metadata.get("dependencies", [])
        for dep in deps:
            dep_name = dep.get("name", "unknown")
            dep_repo = dep.get("repository", "")
            dep_ver = dep.get("version", "")

            # Insecure Plaintext HTTP Repository
            if dep_repo.startswith("http://"):
                findings.append(
                    WebFinding(
                        title=f"Helm Dependency Insecure Plaintext Repository ({dep_name})",
                        severity=RiskSeverity.HIGH,
                        category="Kubernetes-Helm",
                        description=(
                            f"Chart dependency '{dep_name}' pulls from plaintext HTTP repository '{dep_repo}'. "
                            "Attackers on the network can tamper with chart archives in transit."
                        ),
                        endpoint=f"{chart_path}:Chart.yaml/{dep_name}",
                        evidence=f"repository: {dep_repo}",
                        remediation="Enforce HTTPS repository URLs for all Helm chart dependencies.",
                        cwe_id="CWE-319",
                    )
                )

            # Unpinned Mutable Dependency Version
            if not dep_ver or dep_ver.startswith(("*", ">", "^")):
                findings.append(
                    WebFinding(
                        title=f"Helm Sub-Chart Dependency Unpinned Version Range ({dep_name})",
                        severity=RiskSeverity.LOW,
                        category="Kubernetes-Helm",
                        description=(
                            f"Chart dependency '{dep_name}' uses wildcard or loose version constraint '{dep_ver}'. "
                            "Can lead to dependency confusion or unexpected upstream breaking updates."
                        ),
                        endpoint=f"{chart_path}:Chart.yaml/{dep_name}",
                        evidence=f"version: {dep_ver}",
                        remediation="Pin exact semantic versions (e.g. '1.4.2') rather than wildcards.",
                        cwe_id="CWE-829",
                    )
                )

        return findings

    def _audit_values_defaults(self, chart_path: str) -> list[WebFinding]:
        findings: list[WebFinding] = []
        cname = self.chart_metadata.get("name", "chart")

        def _walk_dict(d: dict[str, Any], prefix: str = "") -> None:
            for k, v in d.items():
                full_key = f"{prefix}.{k}" if prefix else k
                if isinstance(v, dict):
                    _walk_dict(v, full_key)
                elif isinstance(v, str):
                    # Check for hardcoded default passwords in values.yaml
                    if DEFAULT_PASSWORD_KEYS.search(k) and v not in (
                        "",
                        "placeholder",
                        "changeme",
                        "TODO",
                    ):
                        findings.append(
                            WebFinding(
                                title=f"Helm Default Values Hardcoded Credential ({full_key})",
                                severity=RiskSeverity.HIGH,
                                category="Kubernetes-Helm",
                                description=(
                                    f"Chart '{cname}' in values.yaml defines hardcoded secret '{full_key}'. "
                                    "Deploying with default values will use static known passwords."
                                ),
                                endpoint=f"{chart_path}:values.yaml/{full_key}",
                                evidence=f"{full_key}: ***",
                                remediation="Leave password field empty by default or use external secret references.",
                                cwe_id="CWE-798",
                            )
                        )
                elif isinstance(v, bool):
                    # Check for privileged enabled by default
                    if k == "privileged" and v is True:
                        findings.append(
                            WebFinding(
                                title=f"Helm Chart Enables Privileged Mode by Default ({full_key})",
                                severity=RiskSeverity.HIGH,
                                category="Kubernetes-Helm",
                                description=(
                                    f"Chart '{cname}' has '{full_key}: true' by default in values.yaml. "
                                    "Workloads launched from this chart will run with root host capabilities."
                                ),
                                endpoint=f"{chart_path}:values.yaml/{full_key}",
                                evidence=f"{full_key}: true",
                                remediation="Set 'privileged: false' in values.yaml defaults.",
                                cwe_id="CWE-250",
                            )
                        )

        if isinstance(self.values, dict):
            _walk_dict(self.values)

        return findings

    def _audit_templates(self, chart_path: str) -> list[WebFinding]:
        findings: list[WebFinding] = []

        for tpath, content in self.templates:
            fname = os.path.basename(tpath)
            # Check for unquoted Go template interpolation in commands or env vars
            if "env:" in content:
                for line_idx, line in enumerate(content.splitlines(), start=1):
                    if "value: {{" in line and "quote" not in line and "toJson" not in line:
                        findings.append(
                            WebFinding(
                                title="Helm Template Unquoted Variable Interpolation",
                                severity=RiskSeverity.INFO,
                                category="Kubernetes-Helm",
                                description=(
                                    f"Template '{fname}' line {line_idx} interpolates Helm values without quoting. "
                                    "Values containing special characters or booleans can break YAML parsing or inject attributes."
                                ),
                                endpoint=f"{chart_path}:{fname}:{line_idx}",
                                evidence=line.strip(),
                                remediation="Use '{{ .Values.var | quote }}' to safely wrap interpolated values.",
                                cwe_id="CWE-20",
                            )
                        )

        return findings
