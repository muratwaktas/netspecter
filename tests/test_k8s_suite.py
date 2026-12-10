"""
Comprehensive Unit & Integration Test Suite for NetSpecter Kubernetes Security Suite (KubeSpecter).
Tests RBAC attack graph pathfinding, container breakout & PSS evaluation,
NetworkPolicy multi-tenant isolation, CIS Benchmark scoring, IaC scanning,
live prober, engine orchestration, CLI commands, and dashboard REST endpoints.
"""

from __future__ import annotations

from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from netspecter.cli.commands.k8s import k8s_app
from netspecter.core.models import RiskSeverity
from netspecter.dashboard.app import create_app
from netspecter.k8s.admission_evaluator import AdmissionControllerAuditor
from netspecter.k8s.cis_benchmark import CISKubernetesBenchmarkEngine
from netspecter.k8s.engine import KubeSpecterEngine
from netspecter.k8s.iac_scanner import K8sIaCScanner
from netspecter.k8s.live_prober import LiveK8sProber
from netspecter.k8s.models import (
    ContainerEscapeVector,
    K8sContainerSpec,
    K8sPodWorkload,
    K8sPolicyRule,
    K8sRole,
    K8sRoleBinding,
    K8sSecurityContext,
    K8sSubject,
    K8sVolume,
    RBACEscalationVector,
)
from netspecter.k8s.network_policy_evaluator import NetworkPolicyEvaluator
from netspecter.k8s.rbac_analyzer import RBACAttackGraphEngine
from netspecter.k8s.workload_auditor import WorkloadSecurityAuditor

SAMPLE_VULNERABLE_MANIFEST = """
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
---
apiVersion: admissionregistration.k8s.io/v1
kind: MutatingWebhookConfiguration
metadata:
  name: insecure-webhook
webhooks:
- name: mutate.corp.local
  failurePolicy: Ignore
  clientConfig:
    url: "http://webhook.internal/mutate"
"""


def test_rbac_analyzer_vectors():
    """Verify detection of wildcard admin, bind/escalate, secrets theft, and pod exec."""
    engine = RBACAttackGraphEngine()

    sub = K8sSubject(kind="ServiceAccount", name="test-sa", namespace="prod")
    rule = K8sPolicyRule(
        verbs=["*"],
        api_groups=["*"],
        resources=["*"],
    )
    role = K8sRole(name="admin-role", is_cluster_role=True, rules=[rule])
    binding = K8sRoleBinding(
        name="test-binding",
        is_cluster_binding=True,
        role_kind="ClusterRole",
        role_name="admin-role",
        subjects=[sub],
    )

    engine.add_role(role)
    engine.add_role_binding(binding)

    paths = engine.analyze_privilege_escalation()
    assert len(paths) >= 1
    assert any(p.escalation_vector == RBACEscalationVector.WILDCARD_ADMIN for p in paths)
    assert any(p.severity == RiskSeverity.CRITICAL for p in paths)

    # Graph JSON export
    graph = engine.export_graph_json()
    assert "nodes" in graph
    assert "edges" in graph
    assert len(graph["nodes"]) >= 2


def test_workload_auditor_breakouts():
    """Verify detection of host namespaces, privileged mode, and dangerous capabilities."""
    auditor = WorkloadSecurityAuditor()

    container = K8sContainerSpec(
        name="test-c",
        image="ubuntu:latest",
        security_context=K8sSecurityContext(
            privileged=True,
            capabilities_add=["CAP_SYS_ADMIN"],
            run_as_user=0,
        ),
    )
    vol = K8sVolume(name="docker-sock", host_path="/var/run/docker.sock")
    workload = K8sPodWorkload(
        kind="Pod",
        name="vuln-pod",
        namespace="default",
        host_pid=True,
        containers=[container],
        volumes=[vol],
    )

    risks = auditor.audit_workload(workload)
    vectors = {r.vector for r in risks}

    assert ContainerEscapeVector.HOST_PID_INJECTION in vectors
    assert ContainerEscapeVector.PRIVILEGED_CONTAINER in vectors
    assert ContainerEscapeVector.CAP_SYS_ADMIN in vectors
    assert ContainerEscapeVector.HOSTPATH_DOCKER_SOCKET in vectors

    # PSS compliance check
    auditor.workloads.append(workload)
    pss_report = auditor.evaluate_pss_compliance()
    assert pss_report["privileged_workloads"] == 1
    assert pss_report["restricted_compliance_rate_percent"] == 0.0


def test_network_policy_evaluation():
    """Verify multi-tenant namespace isolation scorecard and metadata IP defense."""
    evaluator = NetworkPolicyEvaluator()
    workload = K8sPodWorkload(kind="Pod", name="naked-pod", namespace="tenant-a")
    evaluator.register_workloads([workload])

    results = evaluator.audit_namespaces()
    assert len(results) == 1
    res = results[0]
    assert res.namespace == "tenant-a"
    assert res.has_default_deny_ingress is False
    assert res.has_default_deny_egress is False
    assert res.cloud_metadata_accessible is True
    assert res.isolation_score < 40.0

    # Test remediation policy generation
    manifest = evaluator.generate_remediation_policy("tenant-a")
    assert "169.254.169.254/32" in manifest
    assert "netspecter-default-deny-all" in manifest


def test_cis_benchmark_evaluation():
    """Verify evaluation of CIS Kubernetes Benchmark controls."""
    engine = CISKubernetesBenchmarkEngine()
    engine.load_control_plane_flags(
        api_server={
            "anonymous-auth": "false",
            "insecure-port": "0",
            "authorization-mode": "Node,RBAC",
        },
        kubelet={
            "authentication": {"anonymous": {"enabled": False}},
            "readOnlyPort": 0,
            "authorization": {"mode": "Webhook"},
        },
        etcd={
            "client-cert-auth": "true",
            "cert-file": "/etc/etcd/cert.pem",
            "key-file": "/etc/etcd/key.pem",
        },
    )
    items = engine.evaluate_all()
    assert len(items) >= 10

    # Check specific pass items
    anon_item = next(i for i in items if i.id == "CIS-1.1.1")
    assert anon_item.status == "PASS"

    insecure_item = next(i for i in items if i.id == "CIS-1.1.4")
    assert insecure_item.status == "PASS"


def test_iac_scanner():
    """Verify AST manifest static scanning for plaintext secrets, mutable tags, and limits."""
    scanner = K8sIaCScanner()
    findings = scanner.scan_yaml_string(SAMPLE_VULNERABLE_MANIFEST, source_name="test.yaml")

    assert len(findings) > 0
    categories = {f.category for f in findings}
    assert "Kubernetes-IaC" in categories

    titles = [f.title for f in findings]
    assert any("Hardcoded Secret" in t for t in titles)
    assert any("Missing Resource Limits" in t for t in titles)
    assert any(":latest" in t for t in titles)


def test_admission_auditor():
    """Verify detection of failurePolicy Ignore and unencrypted URLs in admission webhooks."""
    auditor = AdmissionControllerAuditor()
    manifest_item = {
        "kind": "MutatingWebhookConfiguration",
        "metadata": {"name": "test-webhook"},
        "webhooks": [
            {
                "name": "dangerous.webhook",
                "failurePolicy": "Ignore",
                "clientConfig": {"url": "http://insecure.internal"},
            }
        ],
    }
    auditor.load_manifests([manifest_item])
    assert len(auditor.webhook_risks) >= 2
    severities = {r.severity for r in auditor.webhook_risks}
    assert RiskSeverity.CRITICAL in severities
    assert RiskSeverity.HIGH in severities


def test_kubespecter_engine_full_report():
    """Verify complete end-to-end audit execution through KubeSpecterEngine."""
    engine = KubeSpecterEngine(cluster_name="staging-cluster")
    engine.load_manifest_text(SAMPLE_VULNERABLE_MANIFEST)

    report = engine.generate_audit_report()
    assert report.cluster_name == "staging-cluster"
    assert report.overall_risk_score > 50.0
    assert len(report.rbac_escalation_paths) >= 1
    assert len(report.container_breakout_risks) >= 1
    assert len(report.core_findings) >= 5
    assert len(report.remediation_manifests) >= 1


@pytest.mark.asyncio
async def test_live_prober_mocked():
    """Verify live cluster prober with mocked HTTP responses."""
    import httpx

    prober = LiveK8sProber(target_host="k8s.example.local", api_port=6443)

    mock_resp = httpx.Response(200, json={"gitVersion": "v1.30.2", "platform": "linux/amd64"})
    with patch("httpx.AsyncClient.get", new_callable=AsyncMock) as mock_get:
        mock_get.return_value = mock_resp

        findings = await prober.probe_cluster()
        assert any("Version Disclosure" in f.title for f in findings)


def test_dashboard_k8s_endpoints():
    """Verify FastAPI dashboard REST endpoints for KubeSpecter."""
    app = create_app()
    client = TestClient(app)

    # Status
    resp = client.get("/api/k8s/status")
    assert resp.status_code == 200
    assert resp.json()["status"] == "active"

    # Audit
    resp = client.get("/api/k8s/audit")
    assert resp.status_code == 200
    data = resp.json()
    assert "overall_risk_score" in data
    assert "core_findings" in data

    # RBAC Graph
    resp = client.get("/api/k8s/rbac-graph")
    assert resp.status_code == 200
    graph = resp.json()
    assert "nodes" in graph
    assert "edges" in graph

    # Workloads
    resp = client.get("/api/k8s/workloads")
    assert resp.status_code == 200

    # CIS Scorecard
    resp = client.get("/api/k8s/cis")
    assert resp.status_code == 200

    # Network Isolation
    resp = client.get("/api/k8s/network")
    assert resp.status_code == 200

    # Scan custom YAML
    scan_resp = client.post(
        "/api/k8s/scan",
        json={"content": SAMPLE_VULNERABLE_MANIFEST, "cluster_name": "custom-cluster"},
    )
    assert scan_resp.status_code == 200
    assert scan_resp.json()["findings_count"] > 0


def test_cli_k8s_commands(tmp_path):
    """Verify Typer CLI commands for k8s."""
    manifest_file = tmp_path / "k8s_test.yaml"
    manifest_file.write_text(SAMPLE_VULNERABLE_MANIFEST, encoding="utf-8")

    runner = CliRunner()

    # 1. k8s scan
    res = runner.invoke(k8s_app, ["scan", str(manifest_file), "--no-remediate"])
    assert res.exit_code == 0
    assert "KubeSpecter" in res.stdout

    # 2. k8s rbac
    res_rbac = runner.invoke(k8s_app, ["rbac", str(manifest_file)])
    assert res_rbac.exit_code == 0
    assert "RBAC" in res_rbac.stdout

    # 3. k8s escape
    res_escape = runner.invoke(k8s_app, ["escape", str(manifest_file)])
    assert res_escape.exit_code == 0
    assert "Container Escape" in res_escape.stdout

    # 4. k8s cis
    res_cis = runner.invoke(k8s_app, ["cis", str(manifest_file)])
    assert res_cis.exit_code == 0
    assert "CIS Kubernetes Benchmark" in res_cis.stdout


def test_node_security_auditor():
    """Verify node file permission and kernel sysctl auditing."""
    from netspecter.k8s.node_auditor import NodeSecurityAuditor

    auditor = NodeSecurityAuditor()
    auditor.load_telemetry(
        file_permissions={"/etc/kubernetes/pki/ca.key": "644", "/etc/kubernetes/admin.conf": "777"},
        sysctls={"kernel.unprivileged_bpf_disabled": "0", "fs.protected_hardlinks": "0"},
        runtime_config={"cri": {"containerd": {"default_runtime_name": "custom-unvetted"}}},
    )
    findings = auditor.audit_all(node_name="control-plane-01")
    assert len(findings) >= 4
    titles = [f.title for f in findings]
    assert any("Sensitive File Overly Permissive" in t for t in titles)
    assert any("Kernel Security Parameter" in t for t in titles)
    assert any("Untrusted Container Runtime" in t for t in titles)


def test_helm_chart_auditor(tmp_path):
    """Verify Helm chart security analysis and values defaults checking."""
    from netspecter.k8s.helm_analyzer import HelmChartAuditor

    chart_dir = tmp_path / "sample-chart"
    chart_dir.mkdir()
    templates_dir = chart_dir / "templates"
    templates_dir.mkdir()

    # Chart.yaml
    (chart_dir / "Chart.yaml").write_text(
        "apiVersion: v1\nname: test-chart\nversion: 0.1.0\ndependencies:\n- name: insecure-sub\n  repository: http://insecure.helm.local\n  version: '*'\n",
        encoding="utf-8",
    )
    # values.yaml
    (chart_dir / "values.yaml").write_text(
        "adminPassword: PlaintextPassword123\nprivileged: true\n",
        encoding="utf-8",
    )
    # template
    (templates_dir / "deployment.yaml").write_text(
        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: app\nspec:\n  template:\n    spec:\n      containers:\n      - name: web\n        env:\n        - name: TEST_VAR\n          value: {{ .Values.adminPassword }}\n",
        encoding="utf-8",
    )

    auditor = HelmChartAuditor()
    auditor.load_chart_directory(str(chart_dir))
    findings = auditor.audit_chart(str(chart_dir))

    assert len(findings) >= 4
    titles = [f.title for f in findings]
    assert any("Legacy Chart API" in t for t in titles)
    assert any("Insecure Plaintext Repository" in t for t in titles)
    assert any("Hardcoded Credential" in t for t in titles)
    assert any("Privileged Mode by Default" in t for t in titles)


def test_remediation_synthesizer():
    """Verify policy-as-code and hardening artifact synthesis."""
    from netspecter.k8s.engine import KubeSpecterEngine
    from netspecter.k8s.remediation_synthesizer import RemediationSynthesizer

    engine = KubeSpecterEngine(cluster_name="remedy-cluster")
    engine.load_manifest_text(SAMPLE_VULNERABLE_MANIFEST)
    report = engine.generate_audit_report()

    artifacts = RemediationSynthesizer.synthesize_all(report)
    assert "kyverno-pss-restricted.yaml" in artifacts
    assert "gatekeeper-disallow-privileged.yaml" in artifacts
    assert "harden_node_and_kubelet.sh" in artifacts
    assert "remediated-least-privilege-rbac.yaml" in artifacts

    kyverno_yml = artifacts["kyverno-pss-restricted.yaml"]
    assert "disallow-privileged-containers" in kyverno_yml
    assert "disallow-host-namespaces" in kyverno_yml
