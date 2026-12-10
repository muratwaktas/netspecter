"""
NetSpecter Dashboard REST API Routes for Kubernetes & Cloud-Native Security Suite (KubeSpecter).
Exposes endpoints for auditing Kubernetes clusters, rendering Cytoscape RBAC attack graphs,
inspecting container breakout risks, CIS Benchmark compliance, and multi-tenant isolation.
"""

from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter
from pydantic import BaseModel, Field

from netspecter.k8s.engine import KubeSpecterEngine
from netspecter.k8s.models import K8sAuditReport

logger = logging.getLogger("netspecter.dashboard.k8s_routes")

k8s_router = APIRouter(prefix="/api/k8s", tags=["Kubernetes Security (KubeSpecter)"])

# Global cache for latest audit report
_CACHED_ENGINE: KubeSpecterEngine | None = None
_CACHED_REPORT: K8sAuditReport | None = None


def _get_engine() -> KubeSpecterEngine:
    global _CACHED_ENGINE
    if _CACHED_ENGINE is None:
        _CACHED_ENGINE = KubeSpecterEngine(cluster_name="production-k8s-cluster")
        # Load sample demo manifests if available
        sample_manifest = """apiVersion: v1
kind: ServiceAccount
metadata:
  name: cicd-deployer
  namespace: default
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: cluster-wildcard-admin
rules:
- apiGroups: ["*"]
  resources: ["*"]
  verbs: ["*"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: cicd-deployer-binding
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: cluster-wildcard-admin
subjects:
- kind: ServiceAccount
  name: cicd-deployer
  namespace: default
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: debug-agent
  namespace: default
spec:
  replicas: 1
  selector:
    matchLabels:
      app: debug-agent
  template:
    metadata:
      labels:
        app: debug-agent
    spec:
      hostPID: true
      hostNetwork: true
      containers:
      - name: agent
        image: debug-tool:latest
        securityContext:
          privileged: true
          capabilities:
            add: ["CAP_SYS_ADMIN"]
        volumeMounts:
        - name: host-root
          mountPath: /host
      volumes:
      - name: host-root
        hostPath:
          path: /
"""
        _CACHED_ENGINE.load_manifest_text(sample_manifest)
    return _CACHED_ENGINE


class K8sScanRequest(BaseModel):
    """Payload to scan raw Kubernetes manifest content."""

    content: str
    filename: str = Field(default="manifest.yaml")
    cluster_name: str = Field(default="k8s-cluster")


class K8sLiveProbeRequest(BaseModel):
    """Payload to probe a live Kubernetes cluster."""

    host: str = Field(default="127.0.0.1")
    port: int = Field(default=6443)
    token: str | None = None
    verify_ssl: bool = False


@k8s_router.get("/status")
def get_k8s_status() -> dict[str, Any]:
    """Retrieve KubeSpecter engine status and capability matrix."""
    return {
        "status": "active",
        "engine": "NetSpecter KubeSpecter Kubernetes & Cloud-Native Security Suite",
        "supported_capabilities": [
            "Graph-based RBAC Privilege Escalation & Attack Pathfinding (BloodHound-style)",
            "Container Breakout & Host Takeover Evaluation (hostPID, hostPath, privileged)",
            "Pod Security Standards (PSS) Compliance (Privileged, Baseline, Restricted)",
            "CIS Kubernetes Benchmark v1.8/v1.9 Automated Compliance Scorecard",
            "NetworkPolicy Multi-Tenant Isolation & Cloud Metadata (169.254.169.254) Defense",
            "Admission Webhook (Mutating/Validating) Security & OPA/Kyverno Validation",
            "Infrastructure-as-Code (IaC) Static YAML & Helm Security AST Analysis",
            "Live Kubelet (10250/10255), API Server & etcd Unauthenticated Prober",
        ],
        "has_cached_report": _CACHED_REPORT is not None,
    }


@k8s_router.get("/audit")
def get_k8s_audit_report() -> dict[str, Any]:
    """Retrieve the latest comprehensive Kubernetes audit report."""
    global _CACHED_REPORT
    engine = _get_engine()
    if _CACHED_REPORT is None:
        _CACHED_REPORT = engine.generate_audit_report()

    return {
        "id": _CACHED_REPORT.id,
        "generated_at": _CACHED_REPORT.generated_at.isoformat(),
        "cluster_name": _CACHED_REPORT.cluster_name,
        "overall_risk_score": _CACHED_REPORT.overall_risk_score,
        "cis_compliance_rate": _CACHED_REPORT.cis_compliance_rate,
        "pss_restricted_compliance_rate": _CACHED_REPORT.pss_restricted_compliance_rate,
        "total_namespaces_scanned": _CACHED_REPORT.total_namespaces_scanned,
        "total_workloads_scanned": _CACHED_REPORT.total_workloads_scanned,
        "total_rbac_bindings_scanned": _CACHED_REPORT.total_rbac_bindings_scanned,
        "rbac_escalation_paths": [p.model_dump() for p in _CACHED_REPORT.rbac_escalation_paths],
        "container_breakout_risks": [
            r.model_dump() for r in _CACHED_REPORT.container_breakout_risks
        ],
        "cis_benchmark_results": [c.model_dump() for c in _CACHED_REPORT.cis_benchmark_results],
        "network_policy_audits": [n.model_dump() for n in _CACHED_REPORT.network_policy_audits],
        "webhook_risks": [w.model_dump() for w in _CACHED_REPORT.webhook_risks],
        "core_findings": [f.model_dump() for f in _CACHED_REPORT.core_findings],
        "remediation_manifest_count": len(_CACHED_REPORT.remediation_manifests),
    }


@k8s_router.get("/rbac-graph")
def get_rbac_attack_graph() -> dict[str, Any]:
    """Retrieve Cytoscape-formatted nodes and edges for interactive RBAC attack graph."""
    engine = _get_engine()
    return engine.rbac_engine.export_graph_json()


@k8s_router.get("/workloads")
def get_workload_audits() -> dict[str, Any]:
    """Retrieve detailed container breakout risks and Pod Security Standard statistics."""
    engine = _get_engine()
    risks = engine.workload_auditor.audit_all()
    pss_stats = engine.workload_auditor.evaluate_pss_compliance()
    return {
        "pss_compliance": pss_stats,
        "total_breakout_risks": len(risks),
        "risks": [r.model_dump() for r in risks],
    }


@k8s_router.get("/cis")
def get_cis_benchmark_scorecard() -> dict[str, Any]:
    """Retrieve CIS Kubernetes Benchmark evaluation results."""
    engine = _get_engine()
    items = engine.cis_engine.evaluate_all()
    passed = sum(1 for i in items if i.status == "PASS")
    total = len(items)
    return {
        "total_rules": total,
        "passed_rules": passed,
        "failed_rules": total - passed,
        "compliance_rate_percent": round((passed / total) * 100.0, 1) if total > 0 else 100.0,
        "items": [i.model_dump() for i in items],
    }


@k8s_router.get("/network")
def get_network_isolation_matrix() -> dict[str, Any]:
    """Retrieve namespace-by-namespace NetworkPolicy multi-tenant isolation scorecard."""
    engine = _get_engine()
    results = engine.network_evaluator.audit_namespaces()
    return {
        "namespaces": [r.model_dump() for r in results],
    }


@k8s_router.post("/scan")
def scan_custom_manifest(request: K8sScanRequest) -> dict[str, Any]:
    """Scan custom Kubernetes YAML content sent via API."""
    temp_engine = KubeSpecterEngine(cluster_name=request.cluster_name)
    temp_engine.load_manifest_text(request.content)
    report = temp_engine.generate_audit_report()

    return {
        "cluster_name": report.cluster_name,
        "overall_risk_score": report.overall_risk_score,
        "cis_compliance_rate": report.cis_compliance_rate,
        "findings_count": len(report.core_findings),
        "rbac_escalation_count": len(report.rbac_escalation_paths),
        "container_breakout_count": len(report.container_breakout_risks),
        "findings": [f.model_dump() for f in report.core_findings],
        "remediation_manifests": report.remediation_manifests,
    }


@k8s_router.get("/remediations")
def get_remediation_manifests() -> dict[str, Any]:
    """Retrieve auto-generated zero-trust NetworkPolicy and PSS YAML manifests."""
    global _CACHED_REPORT
    engine = _get_engine()
    if _CACHED_REPORT is None:
        _CACHED_REPORT = engine.generate_audit_report()

    return {
        "cluster_name": _CACHED_REPORT.cluster_name,
        "manifests": _CACHED_REPORT.remediation_manifests,
    }


@k8s_router.post("/probe")
async def probe_live_cluster_endpoint(request: K8sLiveProbeRequest) -> dict[str, Any]:
    """Execute live active network probing against target cluster host."""
    engine = _get_engine()
    findings = await engine.audit_live_cluster(
        target_host=request.host,
        api_port=request.port,
        token=request.token,
        verify_ssl=request.verify_ssl,
    )
    return {
        "host": request.host,
        "port": request.port,
        "findings_count": len(findings),
        "findings": [f.model_dump() for f in findings],
    }
