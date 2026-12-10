"""
NetSpecter Kubernetes Node & Kernel Security Auditor.
Inspects Kubernetes worker and control plane node configurations, container runtime settings
(containerd/CRI-O), file permissions on sensitive cluster assets (/etc/kubernetes/pki, kubelet.conf),
and validates critical Linux kernel sysctl security parameters.
"""

from __future__ import annotations

import logging
from typing import Any

from netspecter.core.models import RiskSeverity, WebFinding

logger = logging.getLogger("netspecter.k8s.node_auditor")

RECOMMENDED_FILE_PERMISSIONS = {
    "/etc/kubernetes/admin.conf": ("600", "root:root", RiskSeverity.CRITICAL),
    "/etc/kubernetes/kubelet.conf": ("600", "root:root", RiskSeverity.HIGH),
    "/etc/kubernetes/controller-manager.conf": ("600", "root:root", RiskSeverity.HIGH),
    "/etc/kubernetes/scheduler.conf": ("600", "root:root", RiskSeverity.HIGH),
    "/etc/kubernetes/pki/ca.crt": ("644", "root:root", RiskSeverity.MEDIUM),
    "/etc/kubernetes/pki/ca.key": ("600", "root:root", RiskSeverity.CRITICAL),
    "/etc/kubernetes/pki/apiserver.key": ("600", "root:root", RiskSeverity.CRITICAL),
    "/var/lib/etcd": ("700", "etcd:etcd", RiskSeverity.CRITICAL),
    "/var/lib/kubelet/config.yaml": ("600", "root:root", RiskSeverity.HIGH),
}

RECOMMENDED_SYSCTL_PARAMS = {
    "kernel.unprivileged_bpf_disabled": (
        "1",
        RiskSeverity.HIGH,
        "Prevents unprivileged users from loading eBPF programs, mitigating local kernel privilege escalation.",
    ),
    "kernel.kptr_restrict": (
        "2",
        RiskSeverity.MEDIUM,
        "Hides kernel symbol addresses from unprivileged users to defeat kernel exploit payload construction.",
    ),
    "kernel.dmesg_restrict": (
        "1",
        RiskSeverity.LOW,
        "Restricts dmesg access to prevent unprivileged information leakage of kernel pointers and hardware info.",
    ),
    "fs.protected_hardlinks": (
        "1",
        RiskSeverity.MEDIUM,
        "Prevents unprivileged users from creating hard links to files they do not own.",
    ),
    "fs.protected_symlinks": (
        "1",
        RiskSeverity.MEDIUM,
        "Prevents following symlinks in world-writable sticky directories.",
    ),
    "net.ipv4.conf.all.rp_filter": (
        "1",
        RiskSeverity.LOW,
        "Enables strict reverse path filtering to mitigate IP spoofing attacks.",
    ),
    "net.ipv4.conf.all.accept_redirects": (
        "0",
        RiskSeverity.LOW,
        "Disables ICMP redirect acceptance to prevent man-in-the-middle routing attacks.",
    ),
    "net.ipv4.conf.all.send_redirects": ("0", RiskSeverity.LOW, "Disables sending ICMP redirects."),
}


class NodeSecurityAuditor:
    """
    Audits Kubernetes node host configurations, file permissions, and kernel security posture.
    """

    def __init__(self) -> None:
        self.node_file_perms: dict[str, str] = {}
        self.node_sysctls: dict[str, str] = {}
        self.runtime_configs: dict[str, Any] = {}

    def load_telemetry(
        self,
        file_permissions: dict[str, str] | None = None,
        sysctls: dict[str, str] | None = None,
        runtime_config: dict[str, Any] | None = None,
    ) -> None:
        """Ingest observed host file permissions, sysctl values, and CRI settings."""
        if file_permissions:
            self.node_file_perms.update(file_permissions)
        if sysctls:
            self.node_sysctls.update(sysctls)
        if runtime_config:
            self.runtime_configs.update(runtime_config)

    def audit_all(self, node_name: str = "node-1") -> list[WebFinding]:
        """Execute full host node security audit."""
        findings: list[WebFinding] = []
        findings.extend(self.audit_file_permissions(node_name))
        findings.extend(self.audit_sysctl_parameters(node_name))
        findings.extend(self.audit_container_runtime(node_name))
        return findings

    def audit_file_permissions(self, node_name: str = "node-1") -> list[WebFinding]:
        """Audit file permissions on sensitive control plane assets."""
        findings: list[WebFinding] = []

        for fpath, (expected_mode, _, severity) in RECOMMENDED_FILE_PERMISSIONS.items():
            actual_mode = self.node_file_perms.get(fpath)
            if actual_mode and actual_mode != expected_mode:
                # Flag overly permissive permissions
                findings.append(
                    WebFinding(
                        title=f"K8s Node Sensitive File Overly Permissive ({fpath})",
                        severity=severity,
                        category="Kubernetes-Node",
                        description=(
                            f"File '{fpath}' on node '{node_name}' has permissions '{actual_mode}', "
                            f"which is more permissive than recommended '{expected_mode}'."
                        ),
                        endpoint=f"{node_name}:{fpath}",
                        parameter="chmod",
                        evidence=f"actual={actual_mode}, expected={expected_mode}",
                        remediation=f"Execute: chmod {expected_mode} {fpath} && chown root:root {fpath}",
                        cwe_id="CWE-732",
                    )
                )

        return findings

    def audit_sysctl_parameters(self, node_name: str = "node-1") -> list[WebFinding]:
        """Audit Linux host kernel sysctl security settings."""
        findings: list[WebFinding] = []

        for param, (expected_val, severity, rationale) in RECOMMENDED_SYSCTL_PARAMS.items():
            actual_val = self.node_sysctls.get(param)
            if actual_val is not None and str(actual_val).strip() != expected_val:
                findings.append(
                    WebFinding(
                        title=f"K8s Node Kernel Security Parameter Sub-Optimal ({param})",
                        severity=severity,
                        category="Kubernetes-Kernel",
                        description=(
                            f"Kernel sysctl '{param}' on node '{node_name}' is set to '{actual_val}'. "
                            f"Recommended value is '{expected_val}'. {rationale}"
                        ),
                        endpoint=f"{node_name}:sysctl/{param}",
                        parameter=param,
                        evidence=f"actual={actual_val}, expected={expected_val}",
                        remediation=f"Set '{param} = {expected_val}' in /etc/sysctl.d/99-kubernetes-security.conf and run 'sysctl --system'.",
                        cwe_id="CWE-16",
                    )
                )

        return findings

    def audit_container_runtime(self, node_name: str = "node-1") -> list[WebFinding]:
        """Audit containerd or CRI-O runtime security settings."""
        findings: list[WebFinding] = []

        # Check containerd / CRI-O configuration
        cri = self.runtime_configs.get("cri", {})
        containerd = cri.get("containerd", {})
        runtimes = containerd.get("runtimes", {})

        # 1. Default runtime type
        default_runtime = containerd.get("default_runtime_name", "runc")
        if default_runtime not in ("runc", "crun", "kata", "gvisor"):
            findings.append(
                WebFinding(
                    title="K8s Unrecognized or Untrusted Container Runtime",
                    severity=RiskSeverity.MEDIUM,
                    category="Kubernetes-Runtime",
                    description=f"Node '{node_name}' uses unrecognized default runtime '{default_runtime}'.",
                    endpoint=f"{node_name}:cri/containerd",
                    evidence=f"default_runtime_name={default_runtime}",
                    remediation="Use standard audited OCI runtimes such as runc, crun, or sandboxed runtimes (gVisor).",
                    cwe_id="CWE-16",
                )
            )

        # 2. Insecure Registries
        registries = cri.get("registry", {}).get("mirrors", {})
        for reg, cfg in registries.items():
            endpoints = cfg.get("endpoint", [])
            for ep in endpoints:
                if str(ep).startswith("http://"):
                    findings.append(
                        WebFinding(
                            title=f"K8s Insecure Plaintext Image Registry Configured ({reg})",
                            severity=RiskSeverity.HIGH,
                            category="Kubernetes-Runtime",
                            description=(
                                f"Container runtime on node '{node_name}' permits plaintext HTTP image pulls from '{ep}'. "
                                "Vulnerable to man-in-the-middle container image tampering and poisoning."
                            ),
                            endpoint=f"{node_name}:cri/registry/{reg}",
                            evidence=f"endpoint={ep}",
                            remediation="Enforce HTTPS with valid TLS certificates for all container image registries.",
                            cwe_id="CWE-319",
                        )
                    )

        # 3. Privileged user namespaces
        unprivileged_userns = self.node_sysctls.get("kernel.unprivileged_userns_clone", "1")
        if unprivileged_userns == "1" and not runtimes.get("gvisor"):
            # Informational note regarding user namespace clone capabilities
            pass

        return findings
