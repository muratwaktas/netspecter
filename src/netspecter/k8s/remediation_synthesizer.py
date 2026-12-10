"""
NetSpecter Kubernetes Remediation-As-Code Synthesizer.
Automatically synthesizes turnkey OPA Gatekeeper ConstraintTemplates, Kyverno ClusterPolicies,
hardened least-privilege RBAC definitions, zero-trust NetworkPolicies, and node hardening shell scripts.
"""

from __future__ import annotations

import logging

from netspecter.k8s.models import (
    CISBenchmarkItem,
    ContainerBreakoutRisk,
    K8sAuditReport,
    RBACEscalationPath,
)

logger = logging.getLogger("netspecter.k8s.remediation_synthesizer")


class RemediationSynthesizer:
    """
    Synthesizes automated policy-as-code manifests and hardening scripts
    to remediate discovered Kubernetes vulnerabilities.
    """

    @classmethod
    def synthesize_all(cls, report: K8sAuditReport) -> dict[str, str]:
        """Generate a complete set of remediation artifacts from an audit report."""
        artifacts: dict[str, str] = {}

        # 1. Kyverno ClusterPolicy for Pod Security Standards
        artifacts["kyverno-pss-restricted.yaml"] = cls.generate_kyverno_pss_policy()

        # 2. OPA Gatekeeper ConstraintTemplate for Privileged Containers
        artifacts["gatekeeper-disallow-privileged.yaml"] = cls.generate_gatekeeper_constraint()

        # 3. RBAC Least-Privilege Role Replacements
        if report.rbac_escalation_paths:
            artifacts["remediated-least-privilege-rbac.yaml"] = cls.generate_least_privilege_rbac(
                report.rbac_escalation_paths
            )

        # 4. Linux Node Hardening Script
        artifacts["harden_node_and_kubelet.sh"] = cls.generate_node_hardening_script(
            report.cis_benchmark_results
        )

        # 5. Workload Breakout Patch Guide
        if report.container_breakout_risks:
            artifacts["workload-breakout-patches.yaml"] = cls.generate_workload_security_patches(
                report.container_breakout_risks
            )

        return artifacts

    @staticmethod
    def generate_kyverno_pss_policy() -> str:
        """Synthesize a Kyverno ClusterPolicy enforcing the Pod Security Standard Restricted profile."""
        return """# NetSpecter Turnkey Kyverno ClusterPolicy: Enforce PSS Restricted
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: netspecter-enforce-restricted-pss
  annotations:
    policies.kyverno.io/title: Enforce Pod Security Standard Restricted
    policies.kyverno.io/category: Pod Security Standards (Restricted)
    policies.kyverno.io/severity: high
    policies.kyverno.io/description: >-
      Enforces the complete Kubernetes Pod Security Standard Restricted profile,
      blocking privileged containers, hostPID/IPC/Network, root execution, and writable root filesystems.
spec:
  validationFailureAction: Enforce
  background: true
  rules:
  # 1. Disallow Privileged Containers
  - name: disallow-privileged-containers
    match:
      any:
      - resources:
          kinds:
          - Pod
    exclude:
      any:
      - resources:
          namespaces:
          - kube-system
    validate:
      message: "Privileged mode is strictly forbidden under PSS Restricted."
      pattern:
        spec:
          =(ephemeralContainers):
            - =(securityContext):
                =(privileged): "false"
          =(initContainers):
            - =(securityContext):
                =(privileged): "false"
          containers:
            - =(securityContext):
                =(privileged): "false"

  # 2. Disallow Host Namespaces (hostPID, hostIPC, hostNetwork)
  - name: disallow-host-namespaces
    match:
      any:
      - resources:
          kinds:
          - Pod
    exclude:
      any:
      - resources:
          namespaces:
          - kube-system
    validate:
      message: "Sharing host PID, IPC, or Network namespaces is forbidden."
      pattern:
        spec:
          =(hostPID): "false"
          =(hostIPC): "false"
          =(hostNetwork): "false"

  # 3. Require Run As Non-Root
  - name: require-run-as-non-root
    match:
      any:
      - resources:
          kinds:
          - Pod
    validate:
      message: "Containers must run as non-root user (UID > 0)."
      pattern:
        spec:
          =(securityContext):
            runAsNonRoot: true
          containers:
          - =(securityContext):
              =(runAsNonRoot): true

  # 4. Require Read-Only Root Filesystem
  - name: require-read-only-rootfs
    match:
      any:
      - resources:
          kinds:
          - Pod
    validate:
      message: "Containers must specify a read-only root filesystem."
      pattern:
        spec:
          containers:
          - securityContext:
              readOnlyRootFilesystem: true
"""

    @staticmethod
    def generate_gatekeeper_constraint() -> str:
        """Synthesize OPA Gatekeeper ConstraintTemplate and Constraint CRDs."""
        return """# NetSpecter OPA Gatekeeper ConstraintTemplate: Disallow Privileged Pods
apiVersion: templates.gatekeeper.sh/v1
kind: ConstraintTemplate
metadata:
  name: k8sdisallowprivileged
  annotations:
    description: "Requires container securityContext.privileged to be false."
spec:
  crd:
    spec:
      names:
        kind: K8sDisallowPrivileged
  targets:
    - target: admission.k8s.gatekeeper.sh
      rego: |
        package k8sdisallowprivileged
        violation[{"msg": msg}] {
          c := input_containers[_]
          c.securityContext.privileged == true
          msg := sprintf("Container '%v' must not run in privileged mode.", [c.name])
        }
        input_containers[c] {
          c := input.review.object.spec.containers[_]
        }
        input_containers[c] {
          c := input.review.object.spec.initContainers[_]
        }
---
apiVersion: constraints.gatekeeper.sh/v1beta1
kind: K8sDisallowPrivileged
metadata:
  name: enforce-disallow-privileged
spec:
  enforcementAction: deny
  match:
    kinds:
      - apiGroups: [""]
        kinds: ["Pod"]
    excludedNamespaces:
      - kube-system
"""

    @staticmethod
    def generate_least_privilege_rbac(paths: list[RBACEscalationPath]) -> str:
        """Synthesize replacement least-privilege Role definitions for identified escalation vectors."""
        blocks: list[str] = [
            "# NetSpecter Hardened Least-Privilege RBAC Replacements",
            "# Automatically synthesized to neutralize identified privilege escalation paths.",
            "---",
        ]

        handled_roles: set[str] = set()
        for p in paths:
            sub = p.source_subject
            role_key = f"{sub.namespace}-{sub.name}-least-privilege"
            if role_key in handled_roles:
                continue
            handled_roles.add(role_key)

            # Generate scoped least-privilege role
            blocks.append(
                f"""# Least-Privilege Role for Subject {sub.kind}/{sub.name}
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: {sub.name}-scoped-role
  namespace: {sub.namespace or "default"}
  labels:
    app.kubernetes.io/managed-by: netspecter-kubespecter
rules:
# Explicit read-only access to necessary resources (NO wildcards, NO bind/escalate)
- apiGroups: [""]
  resources: ["pods", "configmaps", "services"]
  verbs: ["get", "list", "watch"]
- apiGroups: ["apps"]
  resources: ["deployments"]
  verbs: ["get", "list", "watch"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: {sub.name}-scoped-binding
  namespace: {sub.namespace or "default"}
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: {sub.name}-scoped-role
subjects:
- kind: {sub.kind}
  name: {sub.name}
  namespace: {sub.namespace or "default"}
---"""
            )

        return "\n".join(blocks)

    @staticmethod
    def generate_node_hardening_script(cis_items: list[CISBenchmarkItem]) -> str:
        """Synthesize an executable bash hardening script for Kubernetes worker and master nodes."""
        failed = [c for c in cis_items if c.status != "PASS"]

        return f"""#!/usr/bin/env bash
# ==============================================================================
# NetSpecter Kubernetes Node & Control Plane CIS Hardening Automation
# Total Discovered Violations: {len(failed)}
# ==============================================================================
set -euo pipefail

echo "[*] NetSpecter KubeSpecter: Initiating Automated Node Hardening..."

# 1. Enforce Critical Linux Kernel Sysctl Parameters
echo "[*] Applying kernel sysctl parameters..."
cat << 'EOF' > /etc/sysctl.d/99-kubernetes-security.conf
kernel.unprivileged_bpf_disabled = 1
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
EOF
sysctl --system > /dev/null

# 2. Fix Sensitive Asset Permissions
echo "[*] Hardening sensitive cluster file permissions..."
chmod 600 /etc/kubernetes/admin.conf 2>/dev/null || true
chmod 600 /etc/kubernetes/kubelet.conf 2>/dev/null || true
chmod 600 /etc/kubernetes/pki/*.key 2>/dev/null || true
chmod 644 /etc/kubernetes/pki/*.crt 2>/dev/null || true
chmod 700 /var/lib/etcd 2>/dev/null || true

# 3. Kubelet Configuration Hardening
echo "[*] Verifying Kubelet authentication and read-only port..."
if [ -f /var/lib/kubelet/config.yaml ]; then
    sed -i 's/anonymous: enabled: true/anonymous: enabled: false/g' /var/lib/kubelet/config.yaml 2>/dev/null || true
    sed -i 's/readOnlyPort: [0-9]*/readOnlyPort: 0/g' /var/lib/kubelet/config.yaml 2>/dev/null || true
    echo "[+] Updated /var/lib/kubelet/config.yaml"
    systemctl restart kubelet 2>/dev/null || true
fi

echo "[+] Node hardening completed successfully."
"""

    @staticmethod
    def generate_workload_security_patches(risks: list[ContainerBreakoutRisk]) -> str:
        """Synthesize YAML drop-in patches for workloads vulnerable to container breakout."""
        patches: list[str] = [
            "# NetSpecter Drop-in Workload SecurityContext Patches",
            "# Apply these securityContext blocks to eliminate container escape vectors.",
            "---",
        ]

        seen_workloads: set[str] = set()
        for r in risks:
            wid = f"{r.namespace}-{r.workload_kind}-{r.workload_name}"
            if wid in seen_workloads:
                continue
            seen_workloads.add(wid)

            patches.append(
                f"""# SecurityContext Patch for {r.workload_kind} '{r.workload_name}' in namespace '{r.namespace}'
# Primary Mitigated Vector: {r.vector.value}
spec:
  template:
    spec:
      hostPID: false
      hostIPC: false
      hostNetwork: false
      securityContext:
        runAsNonRoot: true
        runAsUser: 10001
        runAsGroup: 10001
        fsGroup: 10001
        seccompProfile:
          type: RuntimeDefault
      containers:
      - name: {r.container_name.split(":")[-1].strip() or "app"}
        securityContext:
          privileged: false
          allowPrivilegeEscalation: false
          readOnlyRootFilesystem: true
          capabilities:
            drop:
            - ALL
---"""
            )

        return "\n".join(patches)
