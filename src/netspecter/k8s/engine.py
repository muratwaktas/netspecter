"""
NetSpecter Master Kubernetes Security Orchestrator (KubeSpecter Engine).
Unifies RBAC attack graph pathfinding, container escape & PSS auditing,
CIS Kubernetes Benchmark evaluation, NetworkPolicy isolation simulation,
Admission Controller analysis, and live cluster probing into a cohesive report.
"""

from __future__ import annotations

import logging
import os
from typing import Any

import yaml

from netspecter.core.models import RiskSeverity, WebFinding
from netspecter.k8s.admission_evaluator import AdmissionControllerAuditor
from netspecter.k8s.cis_benchmark import CISKubernetesBenchmarkEngine
from netspecter.k8s.iac_scanner import K8sIaCScanner
from netspecter.k8s.live_prober import LiveK8sProber
from netspecter.k8s.models import (
    K8sAuditReport,
)
from netspecter.k8s.network_policy_evaluator import NetworkPolicyEvaluator
from netspecter.k8s.rbac_analyzer import RBACAttackGraphEngine
from netspecter.k8s.remediation_synthesizer import RemediationSynthesizer
from netspecter.k8s.workload_auditor import WorkloadSecurityAuditor

DEFAULT_DEMO_MANIFEST = """
apiVersion: v1
kind: ServiceAccount
metadata:
  name: developer-sa
  namespace: staging
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: privileged-role
rules:
- apiGroups: ["*"]
  resources: ["*"]
  verbs: ["*"]
- apiGroups: ["rbac.authorization.k8s.io"]
  resources: ["clusterroles", "roles"]
  verbs: ["bind", "escalate"]
- apiGroups: [""]
  resources: ["secrets"]
  verbs: ["get", "list"]
- apiGroups: [""]
  resources: ["pods/exec"]
  verbs: ["create"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: dev-binding
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: privileged-role
subjects:
- kind: ServiceAccount
  name: developer-sa
  namespace: staging
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: breakout-workload
  namespace: staging
spec:
  replicas: 1
  selector:
    matchLabels:
      app: breakout
  template:
    metadata:
      labels:
        app: breakout
    spec:
      hostPID: true
      hostNetwork: true
      hostIPC: true
      containers:
      - name: privileged-c
        image: alpine:latest
        securityContext:
          privileged: true
          capabilities:
            add: ["CAP_SYS_ADMIN", "CAP_SYS_PTRACE"]
        volumeMounts:
        - name: root-vol
          mountPath: /host-root
        env:
        - name: DATABASE_PASSWORD
          value: "supersecret123"
      volumes:
      - name: root-vol
        hostPath:
          path: /
"""

logger = logging.getLogger("netspecter.k8s.engine")


class KubeSpecterEngine:
    """
    Master Kubernetes Security Posture Management (KSPM) & Audit Engine.
    """

    def __init__(self, cluster_name: str = "k8s-cluster") -> None:
        self.cluster_name = cluster_name
        self.rbac_engine = RBACAttackGraphEngine()
        self.workload_auditor = WorkloadSecurityAuditor()
        self.network_evaluator = NetworkPolicyEvaluator()
        self.cis_engine = CISKubernetesBenchmarkEngine()
        self.iac_scanner = K8sIaCScanner()
        self.admission_auditor = AdmissionControllerAuditor()

        self.loaded_manifest_items: list[dict[str, Any]] = []

    def load_manifest_text(self, yaml_content: str) -> None:
        """Parse multi-document YAML content and distribute to all sub-engines."""
        try:
            docs = list(yaml.safe_load_all(yaml_content))
            clean_docs = [d for d in docs if isinstance(d, dict)]
            self.loaded_manifest_items.extend(clean_docs)

            self.rbac_engine.load_manifests(clean_docs)
            self.workload_auditor.load_manifests(clean_docs)
            self.network_evaluator.load_manifests(clean_docs)
            self.cis_engine.load_from_manifests(clean_docs)
            self.admission_auditor.load_manifests(clean_docs)
        except yaml.YAMLError as exc:
            logger.error(f"Failed to parse YAML manifest: {exc}")

    def load_directory(self, dir_path: str) -> None:
        """Recursively load all YAML manifests in a directory."""
        if not os.path.exists(dir_path):
            logger.warning(f"Directory '{dir_path}' does not exist.")
            return

        for root, _, files in os.walk(dir_path):
            for f in files:
                if f.endswith((".yaml", ".yml")):
                    filepath = os.path.join(root, f)
                    try:
                        with open(filepath, encoding="utf-8") as yf:
                            self.load_manifest_text(yf.read())
                    except Exception as e:
                        logger.warning(f"Error reading manifest {filepath}: {e}")

    async def audit_live_cluster(
        self,
        target_host: str,
        api_port: int = 6443,
        token: str | None = None,
        verify_ssl: bool = False,
    ) -> list[WebFinding]:
        """Perform active network probing against live cluster endpoints."""
        prober = LiveK8sProber(
            target_host=target_host,
            api_port=api_port,
            token=token,
            verify_ssl=verify_ssl,
        )
        return await prober.probe_cluster()

    def audit_cluster_posture(self) -> K8sAuditReport:
        """
        Audit Kubernetes cluster security posture across RBAC, workloads, network policies, and CIS benchmarks.
        If no manifests are loaded yet, populates with enterprise posture demo baseline before generating the report.
        """
        if not self.loaded_manifest_items:
            self.load_manifest_text(DEFAULT_DEMO_MANIFEST)
        return self.generate_audit_report()

    def generate_audit_report(self) -> K8sAuditReport:
        """
        Execute comprehensive Kubernetes audit across all loaded resources and synthesize final report.
        """
        # Register workloads with network policy evaluator
        self.network_evaluator.register_workloads(self.workload_auditor.workloads)

        # 1. RBAC Analysis
        rbac_paths = self.rbac_engine.analyze_privilege_escalation()

        # 2. Workload & Container Breakout Analysis
        breakout_risks = self.workload_auditor.audit_all()
        pss_stats = self.workload_auditor.evaluate_pss_compliance()

        # 3. NetworkPolicy Isolation Analysis
        network_results = self.network_evaluator.audit_namespaces()

        # 4. CIS Benchmark Evaluation
        cis_items = self.cis_engine.evaluate_all()
        total_cis = len(cis_items)
        passed_cis = sum(1 for c in cis_items if c.status == "PASS")
        cis_rate = round((passed_cis / total_cis) * 100.0, 1) if total_cis > 0 else 100.0

        # 5. Admission Controller Risks
        admission_risks = self.admission_auditor.webhook_risks

        # 6. IaC Static Manifest Findings
        iac_findings = self.iac_scanner.scan_manifest_documents(self.loaded_manifest_items)

        # 7. Convert sub-engine findings to core WebFinding list
        core_findings: list[WebFinding] = list(iac_findings)

        # Convert RBAC paths
        for path in rbac_paths:
            core_findings.append(
                WebFinding(
                    title=f"K8s RBAC Privilege Escalation: {path.escalation_vector.value}",
                    severity=path.severity,
                    category="Kubernetes-RBAC",
                    description=path.description,
                    endpoint=f"Subject/{path.source_subject.kind}:{path.source_subject.name}",
                    evidence="\n".join(path.hops),
                    remediation=path.remediation_guidance,
                    cwe_id="CWE-269",
                )
            )

        # Convert Breakout risks
        for risk in breakout_risks:
            core_findings.append(
                WebFinding(
                    title=f"K8s Container Escape Risk: {risk.vector.value} ({risk.workload_name})",
                    severity=risk.severity,
                    category="Kubernetes-Workload",
                    description=risk.impact,
                    endpoint=f"{risk.namespace}:{risk.workload_kind}/{risk.workload_name}/{risk.container_name}",
                    evidence=risk.host_evidence,
                    remediation=risk.mitigation,
                    cwe_id="CWE-250",
                )
            )

        # Convert Admission risks
        core_findings.extend(self.admission_auditor.convert_to_web_findings())

        # 8. Compute Overall Cluster Risk Score (0.0 to 100.0)
        risk_score = self._compute_cluster_risk_score(
            rbac_paths=rbac_paths,
            breakout_risks=breakout_risks,
            cis_rate=cis_rate,
            network_audits=network_results,
        )

        # 9. Synthesize Remediation Manifests
        remediation_manifests: dict[str, str] = {}
        all_namespaces = {w.namespace for w in self.workload_auditor.workloads} or {"default"}
        for ns in all_namespaces:
            remediation_manifests[f"networkpolicy-{ns}.yaml"] = (
                self.network_evaluator.generate_remediation_policy(ns)
            )
            remediation_manifests[f"namespace-pss-hardening-{ns}.yaml"] = (
                self._generate_pss_namespace_hardening(ns)
            )

        report = K8sAuditReport(
            cluster_name=self.cluster_name,
            total_namespaces_scanned=len(all_namespaces),
            total_workloads_scanned=len(self.workload_auditor.workloads),
            total_rbac_bindings_scanned=len(self.rbac_engine.role_bindings),
            overall_risk_score=risk_score,
            cis_compliance_rate=cis_rate,
            pss_restricted_compliance_rate=pss_stats.get("restricted_compliance_rate_percent", 0.0),
            rbac_escalation_paths=rbac_paths,
            container_breakout_risks=breakout_risks,
            cis_benchmark_results=cis_items,
            network_policy_audits=network_results,
            webhook_risks=admission_risks,
            core_findings=core_findings,
            remediation_manifests=remediation_manifests,
        )

        # Synthesize advanced policy-as-code and hardening manifests
        synthesized = RemediationSynthesizer.synthesize_all(report)
        report.remediation_manifests.update(synthesized)

        return report

    @staticmethod
    def _compute_cluster_risk_score(
        rbac_paths: list[Any],
        breakout_risks: list[Any],
        cis_rate: float,
        network_audits: list[Any],
    ) -> float:
        """Calculate weighted holistic cluster risk index from 0.0 (pristine) to 100.0 (critical)."""
        score = 0.0

        # Critical RBAC escalations
        crit_rbac = sum(1 for p in rbac_paths if p.severity == RiskSeverity.CRITICAL)
        high_rbac = sum(1 for p in rbac_paths if p.severity == RiskSeverity.HIGH)
        score += min(crit_rbac * 20.0 + high_rbac * 8.0, 35.0)

        # Breakout risks
        crit_breakout = sum(1 for b in breakout_risks if b.severity == RiskSeverity.CRITICAL)
        high_breakout = sum(1 for b in breakout_risks if b.severity == RiskSeverity.HIGH)
        score += min(crit_breakout * 15.0 + high_breakout * 6.0, 30.0)

        # CIS non-compliance
        cis_penalty = max(0.0, (100.0 - cis_rate) * 0.20)
        score += min(cis_penalty, 20.0)

        # Network isolation deficit
        if network_audits:
            avg_isolation = sum(n.isolation_score for n in network_audits) / len(network_audits)
            isolation_penalty = max(0.0, (100.0 - avg_isolation) * 0.15)
            score += min(isolation_penalty, 15.0)

        return round(min(score, 100.0), 1)

    @staticmethod
    def _generate_pss_namespace_hardening(namespace: str) -> str:
        """Synthesize YAML to enforce Pod Security Standards on namespace."""
        return f"""# NetSpecter Pod Security Standards (PSS) Namespace Hardening
apiVersion: v1
kind: Namespace
metadata:
  name: {namespace}
  labels:
    pod-security.kubernetes.io/enforce: restricted
    pod-security.kubernetes.io/enforce-version: latest
    pod-security.kubernetes.io/audit: restricted
    pod-security.kubernetes.io/audit-version: latest
    pod-security.kubernetes.io/warn: restricted
    pod-security.kubernetes.io/warn-version: latest
"""
