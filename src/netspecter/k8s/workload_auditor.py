"""
NetSpecter Kubernetes Workload & Container Breakout Security Auditor.
Deeply inspects Pods, Deployments, DaemonSets, StatefulSets, and Jobs against
Kubernetes Pod Security Standards (PSS) and evaluates container escape vectors.
"""

from __future__ import annotations

import logging
from typing import Any

from netspecter.core.models import RiskSeverity
from netspecter.k8s.models import (
    ContainerBreakoutRisk,
    ContainerEscapeVector,
    K8sContainerSpec,
    K8sPodWorkload,
    K8sSecurityContext,
    K8sVolume,
    K8sVolumeMount,
    PodSecurityStandardLevel,
)

logger = logging.getLogger("netspecter.k8s.workload_auditor")

DANGEROUS_HOST_PATHS = {
    "/": (
        RiskSeverity.CRITICAL,
        "Complete host root filesystem mount enabling total host compromise.",
    ),
    "/root": (
        RiskSeverity.CRITICAL,
        "Host root user directory mount containing SSH keys and history.",
    ),
    "/etc": (
        RiskSeverity.CRITICAL,
        "Host configuration directory mount containing /etc/shadow and /etc/kubernetes.",
    ),
    "/etc/shadow": (RiskSeverity.CRITICAL, "Host password hash database mount."),
    "/etc/kubernetes": (
        RiskSeverity.CRITICAL,
        "Control plane configuration and PKI credentials mount.",
    ),
    "/var/run/docker.sock": (
        RiskSeverity.CRITICAL,
        "Docker socket mount enabling container breakout via Docker API.",
    ),
    "/run/containerd/containerd.sock": (
        RiskSeverity.CRITICAL,
        "Containerd socket mount enabling CRI breakout.",
    ),
    "/var/run/crio/crio.sock": (
        RiskSeverity.CRITICAL,
        "CRI-O socket mount enabling runtime breakout.",
    ),
    "/proc": (
        RiskSeverity.HIGH,
        "Host /proc subsystem mount allowing host process inspection and injection.",
    ),
    "/sys": (RiskSeverity.HIGH, "Host /sys subsystem mount allowing kernel parameter tampering."),
    "/var/log": (
        RiskSeverity.MEDIUM,
        "Host system logs mount disclosing sensitive tokens and credentials.",
    ),
}

DANGEROUS_CAPABILITIES = {
    "CAP_SYS_ADMIN": (
        RiskSeverity.CRITICAL,
        ContainerEscapeVector.CAP_SYS_ADMIN,
        "CAP_SYS_ADMIN provides near-root privileges: cgroup breakout, raw filesystem mounting, and BPF loading.",
    ),
    "SYS_ADMIN": (
        RiskSeverity.CRITICAL,
        ContainerEscapeVector.CAP_SYS_ADMIN,
        "CAP_SYS_ADMIN provides near-root privileges: cgroup breakout, raw filesystem mounting, and BPF loading.",
    ),
    "CAP_NET_ADMIN": (
        RiskSeverity.HIGH,
        ContainerEscapeVector.CAP_NET_ADMIN,
        "CAP_NET_ADMIN allows packet sniffing, iptables manipulation, and ARP spoofing across node interfaces.",
    ),
    "NET_ADMIN": (
        RiskSeverity.HIGH,
        ContainerEscapeVector.CAP_NET_ADMIN,
        "CAP_NET_ADMIN allows packet sniffing, iptables manipulation, and ARP spoofing across node interfaces.",
    ),
    "CAP_SYS_PTRACE": (
        RiskSeverity.CRITICAL,
        ContainerEscapeVector.CAP_SYS_PTRACE,
        "CAP_SYS_PTRACE allows attaching ptrace to host processes and injecting arbitrary shellcode.",
    ),
    "SYS_PTRACE": (
        RiskSeverity.CRITICAL,
        ContainerEscapeVector.CAP_SYS_PTRACE,
        "CAP_SYS_PTRACE allows attaching ptrace to host processes and injecting arbitrary shellcode.",
    ),
    "CAP_SYS_MODULE": (
        RiskSeverity.CRITICAL,
        ContainerEscapeVector.CAP_SYS_MODULE,
        "CAP_SYS_MODULE allows inserting arbitrary kernel modules (LKM) directly into the host Linux kernel.",
    ),
    "SYS_MODULE": (
        RiskSeverity.CRITICAL,
        ContainerEscapeVector.CAP_SYS_MODULE,
        "CAP_SYS_MODULE allows inserting arbitrary kernel modules (LKM) directly into the host Linux kernel.",
    ),
    "CAP_DAC_OVERRIDE": (
        RiskSeverity.HIGH,
        ContainerEscapeVector.CAP_DAC_OVERRIDE,
        "CAP_DAC_OVERRIDE bypasses all Unix file read, write, and execute permission checks.",
    ),
    "DAC_OVERRIDE": (
        RiskSeverity.HIGH,
        ContainerEscapeVector.CAP_DAC_OVERRIDE,
        "CAP_DAC_OVERRIDE bypasses all Unix file read, write, and execute permission checks.",
    ),
}


class WorkloadSecurityAuditor:
    """
    Audits Kubernetes workloads for container escape vulnerabilities,
    host compromise vectors, and evaluates compliance with Pod Security Standards.
    """

    def __init__(self) -> None:
        self.workloads: list[K8sPodWorkload] = []

    def load_manifests(self, manifest_items: list[dict[str, Any]]) -> None:
        """Parse raw manifest items into K8sPodWorkload definitions."""
        workload_kinds = {
            "Pod",
            "Deployment",
            "DaemonSet",
            "StatefulSet",
            "Job",
            "CronJob",
            "ReplicationController",
        }

        for item in manifest_items:
            kind = item.get("kind", "")
            if kind not in workload_kinds:
                continue

            metadata = item.get("metadata", {})
            name = metadata.get("name", "unnamed")
            namespace = metadata.get("namespace", "default")
            labels = metadata.get("labels", {})

            # Extract PodSpec depending on resource kind
            if kind == "Pod":
                pod_spec = item.get("spec", {})
            elif kind == "CronJob":
                pod_spec = (
                    item.get("spec", {})
                    .get("jobTemplate", {})
                    .get("spec", {})
                    .get("template", {})
                    .get("spec", {})
                )
            else:
                pod_spec = item.get("spec", {}).get("template", {}).get("spec", {})

            if not pod_spec:
                continue

            containers = self._parse_containers(pod_spec.get("containers", []))
            init_containers = self._parse_containers(pod_spec.get("initContainers", []))
            volumes = self._parse_volumes(pod_spec.get("volumes", []))

            sec_ctx_raw = pod_spec.get("securityContext", {})
            pod_sec_context = self._parse_security_context(sec_ctx_raw)

            workload = K8sPodWorkload(
                kind=kind,
                name=name,
                namespace=namespace,
                labels=labels,
                service_account_name=pod_spec.get("serviceAccountName", "default"),
                automount_service_account_token=pod_spec.get("automountServiceAccountToken", True),
                host_network=pod_spec.get("hostNetwork", False),
                host_pid=pod_spec.get("hostPID", False),
                host_ipc=pod_spec.get("hostIPC", False),
                containers=containers,
                init_containers=init_containers,
                volumes=volumes,
                pod_security_context=pod_sec_context,
                node_name=pod_spec.get("nodeName"),
                node_selector=pod_spec.get("nodeSelector", {}),
            )
            self.workloads.append(workload)

    @staticmethod
    def _parse_security_context(ctx: dict[str, Any]) -> K8sSecurityContext:
        caps = ctx.get("capabilities", {})
        seccomp = ctx.get("seccompProfile", {})
        return K8sSecurityContext(
            privileged=ctx.get("privileged", False),
            run_as_user=ctx.get("runAsUser"),
            run_as_group=ctx.get("runAsGroup"),
            run_as_non_root=ctx.get("runAsNonRoot"),
            read_only_root_filesystem=ctx.get("readOnlyRootFilesystem"),
            allow_privilege_escalation=ctx.get("allowPrivilegeEscalation"),
            capabilities_add=[c.upper() for c in caps.get("add", [])],
            capabilities_drop=[c.upper() for c in caps.get("drop", [])],
            seccomp_profile_type=seccomp.get("type"),
            apparmor_profile=ctx.get("appArmorProfile", {}).get("type"),
            proc_mount=ctx.get("procMount"),
        )

    def _parse_containers(self, container_list: list[dict[str, Any]]) -> list[K8sContainerSpec]:
        specs: list[K8sContainerSpec] = []
        for c in container_list:
            mounts: list[K8sVolumeMount] = []
            for m in c.get("volumeMounts", []):
                mounts.append(
                    K8sVolumeMount(
                        name=m.get("name", ""),
                        mount_path=m.get("mountPath", ""),
                        read_only=m.get("readOnly", False),
                        sub_path=m.get("subPath", ""),
                    )
                )

            res = c.get("resources", {})
            limits = res.get("limits", {})
            requests = res.get("requests", {})

            specs.append(
                K8sContainerSpec(
                    name=c.get("name", "app"),
                    image=c.get("image", ""),
                    image_pull_policy=c.get("imagePullPolicy", "IfNotPresent"),
                    command=c.get("command", []),
                    args=c.get("args", []),
                    security_context=self._parse_security_context(c.get("securityContext", {})),
                    volume_mounts=mounts,
                    env_vars={
                        e.get("name", ""): str(e.get("value", ""))
                        for e in c.get("env", [])
                        if "value" in e
                    },
                    cpu_limit=limits.get("cpu"),
                    memory_limit=limits.get("memory"),
                    cpu_request=requests.get("cpu"),
                    memory_request=requests.get("memory"),
                )
            )
        return specs

    @staticmethod
    def _parse_volumes(volume_list: list[dict[str, Any]]) -> list[K8sVolume]:
        vols: list[K8sVolume] = []
        for v in volume_list:
            hp = v.get("hostPath", {})
            vols.append(
                K8sVolume(
                    name=v.get("name", ""),
                    host_path=hp.get("path") if hp else None,
                    host_path_type=hp.get("type") if hp else None,
                    empty_dir="emptyDir" in v,
                    secret_name=v.get("secret", {}).get("secretName"),
                    config_map_name=v.get("configMap", {}).get("name"),
                    persistent_volume_claim=v.get("persistentVolumeClaim", {}).get("claimName"),
                )
            )
        return vols

    def audit_all(self) -> list[ContainerBreakoutRisk]:
        """Audit all loaded workloads and return identified escape & security risks."""
        risks: list[ContainerBreakoutRisk] = []
        for workload in self.workloads:
            risks.extend(self.audit_workload(workload))
        return risks

    def audit_workload(self, workload: K8sPodWorkload) -> list[ContainerBreakoutRisk]:
        """Perform deep container escape and security evaluation for a single workload."""
        risks: list[ContainerBreakoutRisk] = []

        # 1. Host Namespace Sharing: hostPID
        if workload.host_pid:
            risks.append(
                ContainerBreakoutRisk(
                    workload_kind=workload.kind,
                    workload_name=workload.name,
                    namespace=workload.namespace,
                    container_name="all (pod-level)",
                    vector=ContainerEscapeVector.HOST_PID_INJECTION,
                    severity=RiskSeverity.CRITICAL,
                    pss_level_violated=PodSecurityStandardLevel.BASELINE,
                    impact="Container shares the host PID namespace. Can inspect, ptrace, and inject code into host processes.",
                    mitigation="Set 'spec.hostPID: false' to isolate container processes from the underlying node.",
                    host_evidence="spec.hostPID: true",
                )
            )

        # 2. Host Namespace Sharing: hostIPC
        if workload.host_ipc:
            risks.append(
                ContainerBreakoutRisk(
                    workload_kind=workload.kind,
                    workload_name=workload.name,
                    namespace=workload.namespace,
                    container_name="all (pod-level)",
                    vector=ContainerEscapeVector.HOST_IPC_MEMORY,
                    severity=RiskSeverity.HIGH,
                    pss_level_violated=PodSecurityStandardLevel.BASELINE,
                    impact="Container shares host IPC namespace. Can read/write shared memory segments of host applications.",
                    mitigation="Set 'spec.hostIPC: false' to enforce memory boundary isolation.",
                    host_evidence="spec.hostIPC: true",
                )
            )

        # 3. Host Namespace Sharing: hostNetwork
        if workload.host_network:
            risks.append(
                ContainerBreakoutRisk(
                    workload_kind=workload.kind,
                    workload_name=workload.name,
                    namespace=workload.namespace,
                    container_name="all (pod-level)",
                    vector=ContainerEscapeVector.HOST_NETWORK_SNIFFING,
                    severity=RiskSeverity.HIGH,
                    pss_level_violated=PodSecurityStandardLevel.BASELINE,
                    impact="Container shares host network stack. Can bind to loopback services, sniff all node traffic, and access localhost credentials.",
                    mitigation="Set 'spec.hostNetwork: false' and use standard overlay CNI networking.",
                    host_evidence="spec.hostNetwork: true",
                )
            )

        # 4. Dangerous HostPath Mounts
        for vol in workload.volumes:
            if vol.host_path:
                hp = vol.host_path
                for dpath, (sev, desc) in DANGEROUS_HOST_PATHS.items():
                    if (
                        hp == dpath
                        or (dpath.endswith("/") and hp.startswith(dpath))
                        or hp.startswith(dpath + "/")
                    ):
                        vector = ContainerEscapeVector.HOSTPATH_ROOT_MOUNT
                        if "docker.sock" in hp:
                            vector = ContainerEscapeVector.HOSTPATH_DOCKER_SOCKET
                        elif "containerd.sock" in hp or "crio.sock" in hp:
                            vector = ContainerEscapeVector.HOSTPATH_CONTAINERD_SOCKET

                        risks.append(
                            ContainerBreakoutRisk(
                                workload_kind=workload.kind,
                                workload_name=workload.name,
                                namespace=workload.namespace,
                                container_name=f"Volume: {vol.name}",
                                vector=vector,
                                severity=sev,
                                pss_level_violated=PodSecurityStandardLevel.BASELINE,
                                impact=f"Mounting sensitive host path '{hp}'. {desc}",
                                mitigation="Eliminate hostPath volumes. Use persistentVolumeClaims or emptyDir instead.",
                                host_evidence=f"hostPath.path: {hp}",
                            )
                        )
                        break

        # 5. Container-Level Security Context Audits
        all_containers = workload.containers + workload.init_containers
        for c in all_containers:
            sc = c.security_context

            # 5a. Privileged Mode
            if sc.privileged:
                risks.append(
                    ContainerBreakoutRisk(
                        workload_kind=workload.kind,
                        workload_name=workload.name,
                        namespace=workload.namespace,
                        container_name=c.name,
                        vector=ContainerEscapeVector.PRIVILEGED_CONTAINER,
                        severity=RiskSeverity.CRITICAL,
                        pss_level_violated=PodSecurityStandardLevel.PRIVILEGED,
                        impact="Container runs in privileged mode, disabling all cgroup and capability isolation. Direct host root takeover is trivial.",
                        mitigation="Set 'securityContext.privileged: false'. Grant only specific non-privileged capabilities if required.",
                        host_evidence="securityContext.privileged: true",
                    )
                )

            # 5b. Dangerous Linux Capabilities
            for cap in sc.capabilities_add:
                if cap in DANGEROUS_CAPABILITIES:
                    sev, vector, desc = DANGEROUS_CAPABILITIES[cap]
                    risks.append(
                        ContainerBreakoutRisk(
                            workload_kind=workload.kind,
                            workload_name=workload.name,
                            namespace=workload.namespace,
                            container_name=c.name,
                            vector=vector,
                            severity=sev,
                            pss_level_violated=PodSecurityStandardLevel.BASELINE,
                            impact=f"Container granted capability '{cap}'. {desc}",
                            mitigation=f"Drop capability '{cap}'. Recommended: 'capabilities.drop: [ALL]'.",
                            host_evidence=f"capabilities.add: {cap}",
                        )
                    )

            # 5c. Root Execution
            is_root = (
                sc.run_as_user == 0
                or (sc.run_as_non_root is False)
                or (sc.run_as_user is None and workload.pod_security_context.run_as_user == 0)
            )
            if is_root:
                risks.append(
                    ContainerBreakoutRisk(
                        workload_kind=workload.kind,
                        workload_name=workload.name,
                        namespace=workload.namespace,
                        container_name=c.name,
                        vector=ContainerEscapeVector.CAP_SYS_ADMIN,
                        severity=RiskSeverity.MEDIUM,
                        pss_level_violated=PodSecurityStandardLevel.RESTRICTED,
                        impact="Container runs as root (UID 0). Vulnerabilities inside the container execute with highest privileges.",
                        mitigation="Set 'securityContext.runAsNonRoot: true' and 'runAsUser: 10001'.",
                        host_evidence=f"runAsUser: {sc.run_as_user or 0}",
                    )
                )

            # 5d. Missing Seccomp Profile
            sec_type = sc.seccomp_profile_type or workload.pod_security_context.seccomp_profile_type
            if sec_type in (None, "Unconfined"):
                risks.append(
                    ContainerBreakoutRisk(
                        workload_kind=workload.kind,
                        workload_name=workload.name,
                        namespace=workload.namespace,
                        container_name=c.name,
                        vector=ContainerEscapeVector.UNCONFINED_SECCOMP,
                        severity=RiskSeverity.MEDIUM,
                        pss_level_violated=PodSecurityStandardLevel.RESTRICTED,
                        impact="Seccomp filter is disabled or unconfined. Container can make arbitrary dangerous Linux syscalls.",
                        mitigation="Configure 'seccompProfile.type: RuntimeDefault' to enforce kernel syscall filtering.",
                        host_evidence=f"seccompProfile.type: {sec_type or 'None'}",
                    )
                )

            # 5e. Writable Root Filesystem
            ro_root = sc.read_only_root_filesystem
            if ro_root is not True:
                risks.append(
                    ContainerBreakoutRisk(
                        workload_kind=workload.kind,
                        workload_name=workload.name,
                        namespace=workload.namespace,
                        container_name=c.name,
                        vector=ContainerEscapeVector.MUTABLE_ROOT_FILESYSTEM,
                        severity=RiskSeverity.LOW,
                        pss_level_violated=PodSecurityStandardLevel.RESTRICTED,
                        impact="Root filesystem is writable, allowing attackers to download tools, modify binaries, and establish persistence.",
                        mitigation="Set 'securityContext.readOnlyRootFilesystem: true' and mount temporary writable storage to emptyDir.",
                        host_evidence="readOnlyRootFilesystem: false",
                    )
                )

            # 5f. Allow Privilege Escalation
            if sc.allow_privilege_escalation is not False and not sc.privileged:
                risks.append(
                    ContainerBreakoutRisk(
                        workload_kind=workload.kind,
                        workload_name=workload.name,
                        namespace=workload.namespace,
                        container_name=c.name,
                        vector=ContainerEscapeVector.CAP_SYS_ADMIN,
                        severity=RiskSeverity.MEDIUM,
                        pss_level_violated=PodSecurityStandardLevel.RESTRICTED,
                        impact="allowPrivilegeEscalation is true. Child processes can gain more privileges than their parent via setuid binaries.",
                        mitigation="Set 'securityContext.allowPrivilegeEscalation: false'.",
                        host_evidence="allowPrivilegeEscalation: true",
                    )
                )

            # 5g. ProcMount Unmasked
            if sc.proc_mount and sc.proc_mount.lower() == "unmasked":
                risks.append(
                    ContainerBreakoutRisk(
                        workload_kind=workload.kind,
                        workload_name=workload.name,
                        namespace=workload.namespace,
                        container_name=c.name,
                        vector=ContainerEscapeVector.PROCMOUNT_UNMASKED,
                        severity=RiskSeverity.HIGH,
                        pss_level_violated=PodSecurityStandardLevel.BASELINE,
                        impact="Container uses Unmasked procMount, exposing host /proc pathways like /proc/sys, /proc/sysrq-trigger.",
                        mitigation="Remove procMount: Unmasked or set 'procMount: Default'.",
                        host_evidence="procMount: Unmasked",
                    )
                )

        return risks

    def evaluate_pss_compliance(self) -> dict[str, Any]:
        """
        Evaluate cluster-wide compliance against Kubernetes Pod Security Standards:
        Privileged, Baseline, and Restricted.
        """
        total = len(self.workloads)
        if total == 0:
            return {
                "total": 0,
                "privileged": 0,
                "baseline": 0,
                "restricted": 0,
                "restricted_rate": 100.0,
            }

        privileged_count = 0
        baseline_count = 0
        restricted_count = 0

        for w in self.workloads:
            risks = self.audit_workload(w)
            violated_levels = {r.pss_level_violated for r in risks}

            if PodSecurityStandardLevel.PRIVILEGED in violated_levels:
                privileged_count += 1
            elif PodSecurityStandardLevel.BASELINE in violated_levels:
                baseline_count += 1
            else:
                restricted_count += 1

        restricted_rate = round((restricted_count / total) * 100.0, 2)
        return {
            "total_workloads": total,
            "privileged_workloads": privileged_count,
            "baseline_workloads": baseline_count,
            "restricted_compliant_workloads": restricted_count,
            "restricted_compliance_rate_percent": restricted_rate,
        }
